'use strict';

/**
 * Limite des essais de connexion à l'interface web.
 * Chaque échec (mot de passe ou code de double authentification) est compté à la fois pour le compte
 * (identifiant saisi, en minuscules, même s'il n'existe pas) et pour l'adresse IP. Au bout de
 * maxAttempts échecs, la clé concernée est bloquée lockMinutes minutes. Une connexion réussie remet
 * à zéro le compteur du compte et celui de l'adresse.
 * Stocké en base (table login_attempts) : survit à un redémarrage et le script
 * scripts/reset-password.js peut débloquer un compte même serveur lancé.
 */

const { normalizeAddress } = require('./failureLog');

const normUser = (u) => String(u ?? '').trim().toLowerCase().slice(0, 100);
const userKey = (u) => `user:${normUser(u)}`;
const ipKey = (ip) => `ip:${normalizeAddress(ip)}`;

/**
 * Débloque un compte (et les adresses bloquées par ses échecs) ou une adresse IP.
 * Retourne le nombre de lignes supprimées.
 */
function unlockLogin(db, { username, ip } = {}) {
  let n = 0;
  if (username) {
    const u = normUser(username);
    n += Number(db.prepare('DELETE FROM login_attempts WHERE key = ?').run(userKey(u)).changes);
    // Adresses dont le dernier échec concernait ce compte : sinon il resterait bloqué par son adresse
    n += Number(db.prepare("DELETE FROM login_attempts WHERE key LIKE 'ip:%' AND username = ?").run(u).changes);
  }
  if (ip) n += Number(db.prepare('DELETE FROM login_attempts WHERE key = ?').run(ipKey(ip)).changes);
  return n;
}

function createLoginGuard(db, { maxAttempts = 5, lockMinutes = 15 } = {}) {
  const lockMs = lockMinutes * 60 * 1000;
  const stmt = {
    get: db.prepare('SELECT * FROM login_attempts WHERE key = ?'),
    upsert: db.prepare(`INSERT INTO login_attempts (key, failures, last_failure, locked_until, username)
      VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(key) DO UPDATE SET failures = excluded.failures, last_failure = excluded.last_failure,
        locked_until = excluded.locked_until, username = excluded.username`),
    remove: db.prepare('DELETE FROM login_attempts WHERE key = ?'),
    purge: db.prepare('DELETE FROM login_attempts WHERE last_failure < ? AND (locked_until IS NULL OR locked_until < ?)'),
  };

  const lockedUntil = (key, now = Date.now()) => {
    const row = stmt.get.get(key);
    return row && row.locked_until && row.locked_until > now ? row.locked_until : null;
  };

  /** Blocage en cours pour ce compte ou cette adresse : { until, minutes } ; sinon null. */
  function check(username, ip) {
    const now = Date.now();
    const until = Math.max(lockedUntil(userKey(username), now) || 0, lockedUntil(ipKey(ip), now) || 0);
    if (!until) return null;
    return { until, minutes: Math.max(1, Math.ceil((until - now) / 60000)) };
  }

  /**
   * Enregistre un échec. Retourne { locked, until, minutes, newlyLocked: ['compte'|'adresse'] }.
   * Les échecs plus anciens que la durée de blocage sont oubliés (pas d'accumulation sur des jours).
   */
  function fail(username, ip) {
    const now = Date.now();
    const u = normUser(username);
    const newlyLocked = [];
    let until = 0;
    for (const [key, label] of [[userKey(u), 'compte'], [ipKey(ip), 'adresse']]) {
      const row = stmt.get.get(key);
      const fresh = !row || (row.locked_until && row.locked_until <= now) || now - row.last_failure > lockMs;
      const failures = fresh ? 1 : row.failures + 1;
      let lock = row && !fresh && row.locked_until > now ? row.locked_until : null;
      if (!lock && failures >= maxAttempts) {
        lock = now + lockMs;
        newlyLocked.push(label);
      }
      stmt.upsert.run(key, failures, now, lock, u);
      if (lock) until = Math.max(until, lock);
    }
    if (Math.random() < 0.05) stmt.purge.run(now - lockMs, now);
    return { locked: !!until, until: until || null, minutes: until ? Math.max(1, Math.ceil((until - now) / 60000)) : 0, newlyLocked };
  }

  /** Connexion réussie : compteurs du compte et de l'adresse remis à zéro. */
  function succeed(username, ip) {
    stmt.remove.run(userKey(username));
    stmt.remove.run(ipKey(ip));
  }

  /** Fin du blocage d'un compte (null s'il n'est pas bloqué). */
  const userLockedUntil = (username) => lockedUntil(userKey(username));
  const ipLockedUntil = (ip) => lockedUntil(ipKey(ip));

  return {
    check, fail, succeed, userLockedUntil, ipLockedUntil,
    unlock: (what) => unlockLogin(db, what),
    maxAttempts, lockMinutes,
  };
}

module.exports = { createLoginGuard, unlockLogin, normUser };
