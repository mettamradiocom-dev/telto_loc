'use strict';

/**
 * Déconnexion automatique des sessions de l'interface web.
 *
 * 1. Fermeture de la page (PAGE_CLOSE_LOGOUT_SECONDS) : chaque page ouverte tient un WebSocket /ws.
 *    Quand le dernier WebSocket d'une session se ferme (onglet fermé, navigateur quitté, PC éteint ou
 *    réseau coupé : détecté par le ping/pong toutes les 30 s), sessions.detached_at reçoit l'instant de
 *    fermeture ; une reconnexion le remet à NULL. Une session détachée depuis plus que le délai est
 *    supprimée. Un rechargement de page (reconnexion en quelques secondes) ne déconnecte donc pas.
 *    Une session créée sans qu'aucune page ne se connecte expire de la même façon (detached_at est
 *    renseigné à la création, voir stmt.insertSession dans src/auth.js).
 * 2. Inactivité (IDLE_TIMEOUT_MINUTES) : la page signale les actions de l'utilisateur par le WebSocket
 *    ({ type: 'activity' }, au plus une fois par minute) ; sessions.last_activity_at est mis à jour.
 *    Les requêtes automatiques (rafraîchissements, répétition des commandes) ne comptent pas.
 *    Une session sans activité depuis plus que le délai est supprimée, page ouverte ou non.
 *
 * À la suppression, les pages encore connectées reçoivent { type: 'logout', reason } puis la
 * connexion est fermée avec le code 4001 et la raison (« idle » ou « page_closed »).
 * Un seul gestionnaire pour toutes les connexions (HTTP et HTTPS partagent le même WebSocketServer).
 */

const REASON = { idle: 'idle', closed: 'page_closed' };
const ACTIVITY_MIN_INTERVAL_MS = 5000; // protection contre un client trop bavard

function createSessionTimeout({ db, cfg, log }) {
  const pageCloseMs = Math.max(0, Number(cfg.pageCloseLogoutSeconds) || 0) * 1000;
  const idleMs = Math.max(0, Number(cfg.idleTimeoutMinutes) || 0) * 60000;
  // Nettoyage périodique : 15 s par défaut, plus fréquent pour des délais courts
  const shortest = Math.min(...[pageCloseMs, idleMs].filter((v) => v > 0), Infinity);
  const activityMinMs = idleMs ? Math.min(ACTIVITY_MIN_INTERVAL_MS, idleMs / 10) : ACTIVITY_MIN_INTERVAL_MS;
  const sweepMs = cfg.sessionSweepMs || Math.min(15000, Math.max(1000, Math.floor(shortest / 4)));

  const stmt = {
    fillActivity: db.prepare('UPDATE sessions SET last_activity_at = ? WHERE last_activity_at IS NULL'),
    attachedTokens: db.prepare('SELECT token FROM sessions WHERE detached_at IS NULL'),
    get: db.prepare('SELECT detached_at, last_activity_at FROM sessions WHERE token = ?'),
    attach: db.prepare('UPDATE sessions SET detached_at = NULL WHERE token = ?'),
    detach: db.prepare('UPDATE sessions SET detached_at = ? WHERE token = ?'),
    activity: db.prepare('UPDATE sessions SET last_activity_at = ? WHERE token = ? AND last_activity_at > ?'),
    closed: db.prepare(`SELECT s.token, u.username FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.detached_at IS NOT NULL AND s.detached_at <= ?`),
    idle: db.prepare(`SELECT s.token, u.username FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.last_activity_at <= ?`),
    remove: db.prepare('DELETE FROM sessions WHERE token = ?'),
  };

  /** Pages connectées par jeton de session : Map<token, Set<ws>>. */
  const sockets = new Map();
  let stopped = false;

  /**
   * Cohérence base / connexions : une session marquée connectée (detached_at NULL) sans page connectée
   * à ce processus est détachée maintenant (redémarrage du serveur, insertion sans ces colonnes) ;
   * last_activity_at manquant = maintenant. Les délais partent donc de cet instant.
   */
  function reconcile(now) {
    stmt.fillActivity.run(now);
    for (const { token } of stmt.attachedTokens.all()) {
      if (!sockets.has(token)) stmt.detach.run(now, token);
    }
  }
  // Au démarrage, aucune page n'est connectée : les sessions existantes ont le délai pour se reconnecter
  reconcile(Date.now());

  const safe = (fn) => {
    if (stopped) return;
    try { fn(); } catch (e) { log?.error?.('Session :', e.message); }
  };

  /** Raison d'expiration d'une ligne sessions, ou null. */
  function expiredReason(row, now) {
    if (idleMs && row.last_activity_at != null && now - row.last_activity_at >= idleMs) return REASON.idle;
    if (pageCloseMs && row.detached_at != null && now - row.detached_at >= pageCloseMs) return REASON.closed;
    return null;
  }

  /** Supprime la session et ferme ses pages encore connectées, en leur donnant la raison. */
  function expire(token, reason, username) {
    stmt.remove.run(token);
    const set = sockets.get(token);
    sockets.delete(token);
    if (username) {
      log?.info?.(reason === REASON.idle
        ? `Session de ${username} fermée après ${cfg.idleTimeoutMinutes} min d'inactivité`
        : `Session de ${username} fermée : aucune page ouverte depuis ${cfg.pageCloseLogoutSeconds} s`);
    }
    for (const ws of set || []) {
      if (ws.readyState === 1) ws.send(JSON.stringify({ type: 'logout', reason }));
      if (ws.readyState <= 1) ws.close(4001, reason);
    }
  }

  function onClose(ws) {
    const set = sockets.get(ws.token);
    if (!set || !set.delete(ws)) return;
    if (set.size) return;
    sockets.delete(ws.token);
    // Dernière page de la session fermée : le délai de fermeture commence
    safe(() => stmt.detach.run(Date.now(), ws.token));
  }

  function onMessage(ws, data) {
    let msg;
    try { msg = JSON.parse(String(data)); } catch { return; }
    if (msg?.type !== 'activity') return;
    const now = Date.now();
    if (ws.lastActivityMsg && now - ws.lastActivityMsg < activityMinMs) return;
    ws.lastActivityMsg = now;
    // Une session déjà inactive au-delà du délai n'est pas prolongée (le nettoyage va la supprimer)
    safe(() => stmt.activity.run(now, ws.token, idleMs ? now - idleMs : 0));
  }

  /** À appeler pour chaque nouveau WebSocket authentifié (ws.token renseigné). */
  function attach(ws) {
    if (stopped) return;
    const token = ws.token;
    const now = Date.now();
    const row = stmt.get.get(token);
    if (!row) {
      // Session supprimée entre la vérification et la fin de l'établissement de la connexion
      ws.close(4001, 'Session expirée');
      return;
    }
    const reason = expiredReason(row, now);
    if (reason) {
      // Délai dépassé avant le passage du nettoyage : pas de reconnexion possible
      if (!sockets.has(token)) sockets.set(token, new Set());
      sockets.get(token).add(ws);
      expire(token, reason);
      return;
    }
    let set = sockets.get(token);
    if (!set) sockets.set(token, (set = new Set()));
    set.add(ws);
    if (set.size === 1) stmt.attach.run(token);
    ws.on('close', () => onClose(ws));
    ws.on('message', (data) => onMessage(ws, data));
  }

  /** Supprime les sessions détachées ou inactives au-delà des délais. */
  function sweep() {
    if (stopped) return;
    const now = Date.now();
    reconcile(now);
    const done = new Set();
    if (idleMs) {
      for (const r of stmt.idle.all(now - idleMs)) { done.add(r.token); expire(r.token, REASON.idle, r.username); }
    }
    if (pageCloseMs) {
      for (const r of stmt.closed.all(now - pageCloseMs)) {
        if (!done.has(r.token)) expire(r.token, REASON.closed, r.username);
      }
    }
  }

  const timer = (pageCloseMs || idleMs) ? setInterval(() => safe(sweep), sweepMs) : null;
  timer?.unref();

  function stop() {
    stopped = true;
    if (timer) clearInterval(timer);
  }

  /** Nombre de pages connectées pour un jeton (diagnostic et tests). */
  const openPages = (token) => sockets.get(token)?.size || 0;

  return { attach, sweep, stop, openPages, pageCloseMs, idleMs, sweepMs };
}

module.exports = { createSessionTimeout, REASON };
