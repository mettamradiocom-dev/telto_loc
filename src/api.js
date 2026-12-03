'use strict';

const crypto = require('node:crypto');
const express = require('express');
const { hashPassword, verifyPassword, storedPermissions, ROLES, PERMISSIONS } = require('./auth');
const { transaction } = require('./db');
const { serializeCommand } = require('./deviceManager');
const { describeIo, IO } = require('./teltonika/ioElements');
const { KINDS, normalizeAddress } = require('./failureLog');
const { createTwoFactor } = require('./twoFactor');
const { createLoginGuard, normUser } = require('./loginGuard');

const COLOR_RE = /^#[0-9a-fA-F]{6}$/;

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

/** Valide et normalise les champs d'un matériel. */
function validateDevice(body, partial = false) {
  const out = {};
  const has = (k) => body[k] !== undefined;

  if (!partial || has('name')) {
    const name = String(body.name ?? '').trim();
    if (!name || name.length > 100) throw new HttpError(400, 'Nom obligatoire (100 caractères max.)');
    out.name = name;
  }
  if (!partial || has('imei')) {
    const imei = String(body.imei ?? '').trim();
    if (!/^\d{15}$/.test(imei)) throw new HttpError(400, "L'IMEI doit contenir 15 chiffres");
    out.imei = imei;
  }
  if (!partial || has('transport')) {
    const t = String(body.transport ?? 'tcp').toLowerCase();
    if (!['tcp', 'udp'].includes(t)) throw new HttpError(400, 'Protocole de transport invalide (tcp/udp)');
    out.transport = t;
  }
  if (!partial || has('codec')) {
    const c = String(body.codec ?? '8E').toUpperCase();
    if (!['8', '8E', '16'].includes(c)) throw new HttpError(400, 'Codec invalide (8, 8E ou 16)');
    out.codec = c;
  }
  if (!partial || has('model')) out.model = String(body.model ?? 'FMM920').trim().slice(0, 50) || 'FMM920';
  if (!partial || has('phone')) out.phone = String(body.phone ?? '').trim().slice(0, 30) || null;
  if (!partial || has('description')) out.description = String(body.description ?? '').trim().slice(0, 500) || null;
  if (!partial || has('color')) {
    const color = String(body.color ?? '#2563eb');
    if (!COLOR_RE.test(color)) throw new HttpError(400, 'Couleur invalide');
    out.color = color;
  }
  if (!partial || has('enabled')) out.enabled = body.enabled === undefined ? 1 : body.enabled ? 1 : 0;
  return out;
}

function parseTime(v, def) {
  if (v === undefined || v === '') return def;
  const n = /^\d+$/.test(String(v)) ? Number(v) : Date.parse(v);
  if (!Number.isFinite(n)) throw new HttpError(400, `Date invalide : ${v}`);
  return n;
}

function createApi({ db, auth, manager, config }) {
  const api = express.Router();
  api.use(express.json({ limit: '100kb' }));

  // Double authentification obligatoire (src/twoFactor.js) et limite des essais (src/loginGuard.js)
  const twoFactor = createTwoFactor(db);
  const guard = createLoginGuard(db, { maxAttempts: config.loginMaxAttempts ?? 5, lockMinutes: config.loginLockMinutes ?? 15 });
  const twoFactorEnabled = db.prepare('SELECT totp_enabled FROM users WHERE id = ?');

  /**
   * Une session ne s'obtient qu'après la 2FA ; une session ouverte avant sa mise en place (mise à jour
   * du serveur) ou sur un compte dont la 2FA a été réinitialisée hors ligne est refusée : l'interface
   * revient à l'écran de connexion, où la configuration est imposée.
   */
  const requireTwoFactor = (req, res, next) => {
    if (twoFactorEnabled.get(req.user.id)?.totp_enabled === 1) return next();
    res.status(403).json({ error: 'Double authentification à configurer : reconnectez-vous', twoFactorRequired: true });
  };

  // Contrôles d'accès : tout est vérifié ici, l'interface ne fait que refléter ces droits.
  const authed = [auth.require(), requireTwoFactor];
  const perm = (p) => [auth.require(p), requireTwoFactor];
  const admin = [auth.require('admin'), requireTwoFactor];

  const wrap = (fn) => (req, res, next) => {
    try {
      const r = fn(req, res);
      if (r !== undefined) res.json(r);
    } catch (e) {
      next(e);
    }
  };

  /* -------------------- Authentification (mot de passe puis 2FA) -------------------- */

  // Hash factice : un identifiant inconnu coûte le même calcul scrypt qu'un compte existant
  const dummyHash = hashPassword(crypto.randomBytes(16).toString('hex'));
  const userById = db.prepare('SELECT * FROM users WHERE id = ?');
  const clientIp = (req) => normalizeAddress(req.ip || req.socket?.remoteAddress || '');

  /** Réponse 429, identique que le compte existe ou non. */
  const tooMany = (res, lock) => {
    res.setHeader('Retry-After', String(lock.minutes * 60));
    return new HttpError(429, `Trop de tentatives, réessayez dans ${lock.minutes} min`);
  };

  /** Journal (page Connexions) : jamais de mot de passe ni de code, seulement l'identifiant saisi et l'adresse. */
  const logLogin = (req, kind, username, message) => manager.recordFailure({
    transport: 'web', address: clientIp(req), kind, imei: normUser(username), message,
  });

  /** Blocage en cours pour ce compte ou cette adresse : tentative refusée (journalisée) avant toute vérification. */
  function assertNotLocked(req, res, username) {
    const lock = guard.check(username, clientIp(req));
    if (!lock) return;
    logLogin(req, 'login_locked', username, 'tentative refusée : connexion bloquée après trop d\'échecs');
    throw tooMany(res, lock);
  }

  /** Échec de mot de passe ou de code : compté, journalisé ; retourne l'erreur 429 si le blocage commence. */
  function loginFailed(req, res, username, message) {
    logLogin(req, 'login_failed', username, message);
    const r = guard.fail(username, clientIp(req));
    if (r.newlyLocked.length) {
      const what = r.newlyLocked.length === 2 ? 'compte et adresse bloqués' : `${r.newlyLocked[0]} bloqué${r.newlyLocked[0] === 'adresse' ? 'e' : ''}`;
      logLogin(req, 'login_locked', username, `${what} ${guard.lockMinutes} min après ${guard.maxAttempts} échecs`);
    }
    return r.locked ? tooMany(res, r) : null;
  }

  /** Second facteur validé : compteurs remis à zéro, session créée (cookie). */
  function finishLogin(req, res, challenge, user) {
    twoFactor.dropChallenge(challenge);
    guard.succeed(user.username, clientIp(req));
    const session = auth.createSession(user);
    auth.setCookie(res, session.token);
    return session.user;
  }

  const expiredStep = () => new HttpError(401, 'Étape de connexion expirée : saisissez à nouveau votre mot de passe');

  /**
   * Étape 1 : mot de passe. Aucune session n'est créée : on renvoie un challenge pour l'étape 2,
   * { step: 'totp' } si la 2FA est active, sinon { step: 'setup', secret, otpauthUrl } (configuration imposée).
   */
  api.post('/auth/login', wrap((req, res) => {
    const username = String(req.body?.username ?? '').trim().slice(0, 100);
    const password = String(req.body?.password ?? '');
    assertNotLocked(req, res, username);
    const user = username ? db.prepare('SELECT * FROM users WHERE username = ?').get(username) : null;
    const passwordOk = verifyPassword(password, user ? user.password_hash : dummyHash);
    if (!user || !passwordOk) {
      throw loginFailed(req, res, username, 'mot de passe incorrect ou identifiant inconnu')
        || new HttpError(401, 'Identifiant ou mot de passe incorrect');
    }
    const base = { userId: user.id, username: user.username };
    if (user.totp_enabled === 1) return { step: 'totp', challenge: twoFactor.createChallenge({ ...base, kind: 'totp' }) };
    const { secret, otpauthUrl } = twoFactor.proposeSecret(user.username);
    return { step: 'setup', challenge: twoFactor.createChallenge({ ...base, kind: 'setup', secret }), secret, otpauthUrl };
  }));

  /** Étape 2 (2FA active) : code TOTP ou code de secours. */
  api.post('/auth/login/totp', wrap((req, res) => {
    const token = req.body?.challenge;
    const c = twoFactor.getChallenge(token, 'totp');
    if (!c) throw expiredStep();
    assertNotLocked(req, res, c.username);
    const result = twoFactor.verifyCode(c.userId, req.body?.code);
    if (!result) {
      twoFactor.failChallenge(token);
      throw loginFailed(req, res, c.username, 'code de vérification incorrect') || new HttpError(401, 'Code incorrect');
    }
    const user = userById.get(c.userId);
    if (!user) throw expiredStep();
    const out = { user: finishLogin(req, res, token, user) };
    if (result.method === 'recovery') Object.assign(out, { recoveryCodeUsed: true, recoveryCodesLeft: result.recoveryCodesLeft });
    return out;
  }));

  /** Étape 2 (première fois) : code de l'authentificateur fraîchement configuré -> 2FA activée + codes de secours. */
  api.post('/auth/login/setup', wrap((req, res) => {
    const token = req.body?.challenge;
    const c = twoFactor.getChallenge(token, 'setup');
    if (!c) throw expiredStep();
    assertNotLocked(req, res, c.username);
    const user = userById.get(c.userId);
    if (!user) throw expiredStep();
    if (user.totp_enabled === 1) {
      twoFactor.dropChallenge(token);
      throw new HttpError(409, 'La double authentification est déjà configurée pour ce compte : reconnectez-vous');
    }
    const step = twoFactor.verifySetupCode(c.secret, req.body?.code);
    if (step === null) {
      twoFactor.failChallenge(token);
      throw loginFailed(req, res, c.username, 'code de configuration 2FA incorrect')
        || new HttpError(401, 'Code incorrect : vérifiez que l\'heure du téléphone est à jour et saisissez le code affiché');
    }
    const recoveryCodes = twoFactor.enable(user.id, c.secret, step);
    return { user: finishLogin(req, res, token, user), recoveryCodes };
  }));

  api.post('/auth/logout', wrap((req, res) => {
    auth.logout(req);
    auth.clearCookie(res);
    return { ok: true };
  }));

  api.get('/auth/me', authed, wrap((req) => ({ user: req.user })));

  api.post('/auth/password', authed, wrap((req) => {
    const { current, next } = req.body || {};
    const row = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(req.user.id);
    if (!verifyPassword(String(current || ''), row.password_hash)) throw new HttpError(400, 'Mot de passe actuel incorrect');
    if (String(next || '').length < 8) throw new HttpError(400, 'Le nouveau mot de passe doit faire au moins 8 caractères');
    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(String(next)), req.user.id);
    return { ok: true };
  }));

  /* -------------------- Ma double authentification (Paramètres) -------------------- */

  api.get('/auth/2fa', authed, wrap((req) => twoFactor.status(req.user.id)));

  /** Code actuel exigé par les paramètres 2FA : mêmes compteurs d'échecs que la connexion. */
  function checkCurrentCode(req, res, code, allowRecovery) {
    assertNotLocked(req, res, req.user.username);
    const r = twoFactor.verifyCode(req.user.id, code, { allowRecovery });
    if (!r) throw loginFailed(req, res, req.user.username, 'code de vérification incorrect (paramètres 2FA)') || new HttpError(400, 'Code incorrect');
    return r;
  }

  /** Nouveaux codes de secours (les anciens sont invalidés) ; exige un code TOTP actuel. */
  api.post('/auth/2fa/recovery-codes', authed, wrap((req, res) => {
    checkCurrentCode(req, res, req.body?.code, false);
    return { recoveryCodes: twoFactor.regenerateRecoveryCodes(req.user.id) };
  }));

  /** Changer d'authentificateur, étape 1 : mot de passe + code actuel (ou code de secours) -> nouveau secret. */
  api.post('/auth/2fa/reconfigure', authed, wrap((req, res) => {
    const row = userById.get(req.user.id);
    assertNotLocked(req, res, row.username);
    if (!verifyPassword(String(req.body?.password ?? ''), row.password_hash)) {
      throw loginFailed(req, res, row.username, 'mot de passe incorrect (paramètres 2FA)') || new HttpError(400, 'Mot de passe incorrect');
    }
    checkCurrentCode(req, res, req.body?.code, true);
    const { secret, otpauthUrl } = twoFactor.proposeSecret(row.username);
    return { challenge: twoFactor.createChallenge({ kind: 'reconfigure', userId: row.id, username: row.username, secret }), secret, otpauthUrl };
  }));

  /** Changer d'authentificateur, étape 2 : code du nouvel authentificateur -> secret remplacé + nouveaux codes de secours. */
  api.post('/auth/2fa/reconfigure/confirm', authed, wrap((req) => {
    const token = req.body?.challenge;
    const c = twoFactor.getChallenge(token, 'reconfigure');
    if (!c || c.userId !== req.user.id) throw new HttpError(400, 'Configuration expirée : recommencez');
    const step = twoFactor.verifySetupCode(c.secret, req.body?.code);
    if (step === null) {
      twoFactor.failChallenge(token);
      throw new HttpError(400, 'Code incorrect : vérifiez que l\'heure du téléphone est à jour et saisissez le code affiché');
    }
    twoFactor.dropChallenge(token);
    return { recoveryCodes: twoFactor.enable(req.user.id, c.secret, step) };
  }));

  /* -------------------- Informations serveur -------------------- */

  api.get('/server', authed, wrap(() => ({
    publicHost: config.publicHost,
    tcp: { enabled: config.tcpEnabled, port: config.tcpPort },
    udp: { enabled: config.udpEnabled, port: config.udpPort },
    offlineAfterSeconds: config.offlineAfterSeconds,
    retentionDays: config.retentionDays,
    // Déconnexion automatique (0 = désactivé) : l'interface affiche l'avertissement d'inactivité
    session: { idleTimeoutMinutes: config.idleTimeoutMinutes, pageCloseLogoutSeconds: config.pageCloseLogoutSeconds },
    codecs: [
      { id: '8', label: 'Codec 8', description: 'Standard, IO ID sur 1 octet (≤ 255).' },
      { id: '8E', label: 'Codec 8 Extended', description: 'IO ID sur 2 octets et IO de longueur variable. Recommandé pour le FMM920.' },
      { id: '16', label: 'Codec 16', description: 'IO ID sur 2 octets + type de génération de l\'évènement.' },
    ],
    transports: [
      { id: 'tcp', label: 'TCP', description: 'Connexion persistante, accusé par trame, commandes Codec 12 immédiates.' },
      { id: 'udp', label: 'UDP', description: 'Moins de données mobiles ; commandes envoyées après la prochaine transmission.' },
    ],
    ioDictionary: Object.entries(IO).map(([id, d]) => ({ id: Number(id), name: d.name, unit: d.unit || null })),
  })));

  /* -------------------- Matériels -------------------- */

  /** Tracker inexistant OU non attribué : même réponse 404, pour ne pas révéler son existence. */
  const getDeviceOr404 = (req) => {
    const d = db.prepare('SELECT * FROM devices WHERE id = ?').get(Number(req.params.id));
    if (!d || !auth.canAccess(req.access, d.id)) throw new HttpError(404, 'Matériel introuvable');
    return d;
  };

  api.get('/devices', authed, wrap((req) => manager.getAll().filter((d) => auth.canAccess(req.access, d.id))));

  api.get('/devices/:id', authed, wrap((req) => manager.serialize(getDeviceOr404(req))));

  api.post('/devices', perm('manage_devices'), wrap((req, res) => {
    const d = validateDevice(req.body || {});
    if (db.prepare('SELECT 1 FROM devices WHERE imei = ?').get(d.imei)) throw new HttpError(409, 'Cet IMEI est déjà enregistré');
    const id = transaction(db, () => {
      const info = db.prepare(`INSERT INTO devices (name, imei, model, transport, codec, phone, description, color, enabled, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(d.name, d.imei, d.model, d.transport, d.codec, d.phone,
        d.description, d.color, d.enabled, Date.now());
      const newId = Number(info.lastInsertRowid);
      // Le créateur sans accès global voit le tracker qu'il vient d'ajouter
      if (!req.access.all) db.prepare('INSERT OR IGNORE INTO user_devices (user_id, device_id) VALUES (?, ?)').run(req.user.id, newId);
      return newId;
    });
    manager.failures.forgetImei(d.imei);
    if (!req.access.all) auth.changed(); // droits temps réel du créateur à jour avant la diffusion
    manager.emitDevice(id);
    res.status(201);
    return manager.getById(id);
  }));

  api.put('/devices/:id', perm('edit_devices'), wrap((req) => {
    const existing = getDeviceOr404(req);
    const d = validateDevice(req.body || {}, true);
    if (d.imei && d.imei !== existing.imei && db.prepare('SELECT 1 FROM devices WHERE imei = ?').get(d.imei)) {
      throw new HttpError(409, 'Cet IMEI est déjà enregistré');
    }
    const keys = Object.keys(d);
    if (keys.length) {
      db.prepare(`UPDATE devices SET ${keys.map((k) => `${k} = ?`).join(', ')} WHERE id = ?`)
        .run(...keys.map((k) => d[k]), existing.id);
      // La configuration a changé : les refus passés ne sont plus d'actualité
      manager.failures.forgetImei(existing.imei);
      if (d.imei) manager.failures.forgetImei(d.imei);
    }
    manager.emitDevice(existing.id);
    return manager.getById(existing.id);
  }));

  api.delete('/devices/:id', perm('manage_devices'), wrap((req) => {
    const d = getDeviceOr404(req);
    db.prepare('DELETE FROM devices WHERE id = ?').run(d.id); // user_devices : ON DELETE CASCADE
    // Diffusé aux seuls clients qui voyaient ce tracker (droits en cache pas encore rafraîchis)
    manager.emit('deviceDeleted', { id: d.id });
    auth.changed();
    return { ok: true };
  }));

  /* -------------------- Historique -------------------- */

  function queryPositions(req) {
    const d = getDeviceOr404(req);
    const to = parseTime(req.query.to, Date.now());
    const from = parseTime(req.query.from, to - 24 * 3600 * 1000);
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 5000, 1), 50000);
    const validOnly = req.query.all !== '1';
    const rows = db.prepare(`SELECT * FROM positions WHERE device_id = ? AND ts BETWEEN ? AND ?
      ${validOnly ? 'AND valid = 1' : ''} ORDER BY ts ASC LIMIT ?`).all(d.id, from, to, limit);
    return { device: d, from, to, rows };
  }

  api.get('/devices/:id/positions', authed, wrap((req) => {
    const { from, to, rows } = queryPositions(req);
    return {
      from,
      to,
      count: rows.length,
      positions: rows.map((p) => ({
        id: p.id,
        time: p.ts,
        receivedAt: p.received_at,
        lat: p.lat,
        lng: p.lng,
        altitude: p.altitude,
        angle: p.angle,
        satellites: p.satellites,
        speed: p.speed,
        valid: !!p.valid,
        priority: p.priority,
        eventIo: p.event_io,
        generationType: p.generation_type,
        codec: p.codec,
        transport: p.transport,
        io: describeIo(JSON.parse(p.io || '{}')),
      })),
    };
  }));

  api.get('/devices/:id/positions.csv', authed, (req, res, next) => {
    try {
      const { device, rows } = queryPositions(req);
      const ioIds = [...new Set(rows.flatMap((p) => Object.keys(JSON.parse(p.io || '{}')).map(Number)))].sort((a, b) => a - b);
      const header = ['date_utc', 'latitude', 'longitude', 'altitude', 'cap', 'satellites', 'vitesse_kmh', 'priorite',
        'evenement_io', 'codec', 'transport', ...ioIds.map((id) => `io_${id}${IO[id] ? '_' + IO[id].key : ''}`)];
      const lines = [header.join(';')];
      for (const p of rows) {
        const io = JSON.parse(p.io || '{}');
        lines.push([new Date(p.ts).toISOString(), p.lat, p.lng, p.altitude, p.angle, p.satellites, p.speed,
          p.priority, p.event_io, p.codec, p.transport, ...ioIds.map((id) => io[id]?.value ?? '')].join(';'));
      }
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="positions_${device.imei}.csv"`);
      res.send('﻿' + lines.join('\n'));
    } catch (e) {
      next(e);
    }
  });

  /* -------------------- Commandes Codec 12 -------------------- */

  api.get('/devices/:id/commands', authed, wrap((req) => {
    const d = getDeviceOr404(req);
    return db.prepare(`SELECT c.*, u.username FROM commands c LEFT JOIN users u ON u.id = c.user_id
      WHERE c.device_id = ? ORDER BY c.id DESC LIMIT 100`).all(d.id).map(serializeCommand);
  }));

  api.post('/devices/:id/commands', perm('send_commands'), wrap((req, res) => {
    const d = getDeviceOr404(req);
    const text = String(req.body?.command ?? '').trim();
    if (!text || text.length > 512 || !/^[\x20-\x7e]+$/.test(text)) {
      throw new HttpError(400, 'Commande invalide (ASCII imprimable, 512 caractères max.)');
    }
    res.status(201);
    return serializeCommand(manager.queueCommand(d.id, req.user.id, text));
  }));

  api.delete('/devices/:id/commands/:cmdId', perm('send_commands'), wrap((req) => {
    const d = getDeviceOr404(req);
    const r = db.prepare(`UPDATE commands SET status = 'cancelled' WHERE id = ? AND device_id = ? AND status = 'pending'`)
      .run(Number(req.params.cmdId), d.id);
    if (!r.changes) throw new HttpError(400, 'Seules les commandes en attente peuvent être annulées');
    manager.emitCommand(Number(req.params.cmdId));
    return { ok: true };
  }));

  /* -------------------- Connexions échouées -------------------- */

  /**
   * IMEI des trackers enregistrés que l'utilisateur ne voit pas : leurs lignes sont masquées.
   * Les IMEI inconnus (non enregistrés) restent visibles.
   */
  const hiddenImeis = (req) => (req.access.all ? null
    : db.prepare('SELECT id, imei FROM devices').all().filter((d) => !req.access.ids.has(d.id)).map((d) => d.imei));

  api.get('/connection-failures', perm('view_failures'), wrap((req) => {
    const hours = req.query.hours === undefined ? 24 : Math.max(parseInt(req.query.hours, 10) || 0, 0);
    const kind = req.query.kind || undefined;
    const transport = req.query.transport || undefined;
    if (kind && !KINDS[kind]) throw new HttpError(400, 'Type inconnu');
    if (transport && !['tcp', 'udp', 'web'].includes(transport)) throw new HttpError(400, 'Transport invalide');
    const result = manager.failures.list({ hours, kind, transport, hiddenImeis: hiddenImeis(req) });
    // Blocages de connexion : fin du blocage encore en cours (compte ou adresse), null s'il est terminé
    for (const f of result.items) {
      if (f.kind === 'login_locked') {
        f.lockedUntil = Math.max(guard.userLockedUntil(f.username || '') || 0, guard.ipLockedUntil(f.address) || 0) || null;
      }
    }
    return {
      hours,
      kinds: Object.entries(KINDS).map(([id, k]) => ({ id, label: k.label, hint: k.hint })),
      ...result,
    };
  }));

  /** Débloque le compte et l'adresse d'une ligne « Connexion bloquée » (administrateurs). */
  api.post('/connection-failures/:id/unlock', admin, wrap((req) => {
    const f = manager.failures.get(Number(req.params.id));
    if (!f || f.kind !== 'login_locked') throw new HttpError(404, 'Blocage introuvable');
    guard.unlock({ username: f.username, ip: f.address });
    return { ok: true };
  }));

  api.delete('/connection-failures/:id', perm('view_failures'), wrap((req) => {
    const f = manager.failures.get(Number(req.params.id));
    if (!f || (f.imei && (hiddenImeis(req) || []).includes(f.imei))) throw new HttpError(404, 'Entrée introuvable');
    manager.failures.remove(f.id);
    return { ok: true };
  }));

  api.delete('/connection-failures', perm('view_failures'), wrap((req) => {
    const kind = req.query.kind || undefined;
    if (kind && !KINDS[kind]) throw new HttpError(400, 'Type inconnu');
    return { ok: true, deleted: manager.failures.clear({ kind, hiddenImeis: hiddenImeis(req) }) };
  }));

  /* -------------------- Utilisateurs (administrateurs uniquement) -------------------- */

  const userDeviceIds = (userId) => db.prepare('SELECT device_id FROM user_devices WHERE user_id = ? ORDER BY device_id')
    .all(userId).map((r) => r.device_id);

  const serializeUser = (u) => ({
    id: u.id,
    username: u.username,
    role: u.role,
    permissions: storedPermissions(u), // telles qu'enregistrées (ignorées pour un administrateur)
    deviceIds: userDeviceIds(u.id),
    createdAt: u.created_at,
    lastLogin: u.last_login,
    // Double authentification : active, ou à configurer à la prochaine connexion (le secret n'est jamais renvoyé)
    twoFactor: u.totp_enabled === 1,
    recoveryCodesLeft: u.totp_enabled === 1 ? twoFactor.recoveryCodesLeft(u.id) : 0,
    lockedUntil: guard.userLockedUntil(u.username), // connexion bloquée après trop d'échecs (null sinon)
  });

  const getUserOr404 = (id) => {
    const u = db.prepare('SELECT * FROM users WHERE id = ?').get(Number(id));
    if (!u) throw new HttpError(404, 'Utilisateur introuvable');
    return u;
  };

  /** Accepte { edit_devices: true, ... } ou ['edit_devices', ...]. Retourne un objet partiel. */
  function parsePermissions(value) {
    if (value === undefined) return {};
    const out = {};
    if (Array.isArray(value)) {
      for (const p of value) {
        if (!PERMISSIONS.includes(p)) throw new HttpError(400, `Permission inconnue : ${p}`);
        out[p] = true;
      }
      for (const p of PERMISSIONS) out[p] = !!out[p];
      return out;
    }
    if (typeof value !== 'object' || value === null) throw new HttpError(400, 'Permissions invalides');
    for (const [k, v] of Object.entries(value)) {
      if (!PERMISSIONS.includes(k)) throw new HttpError(400, `Permission inconnue : ${k}`);
      out[k] = !!v;
    }
    return out;
  }

  /** Liste d'identifiants de trackers existants, sans doublon. */
  function parseDeviceIds(value) {
    if (value === undefined) return undefined;
    if (!Array.isArray(value)) throw new HttpError(400, 'device_ids doit être une liste');
    const ids = [...new Set(value.map(Number))];
    if (ids.some((id) => !Number.isInteger(id) || id <= 0)) throw new HttpError(400, 'Identifiant de matériel invalide');
    const known = new Set(db.prepare('SELECT id FROM devices').all().map((r) => r.id));
    const missing = ids.filter((id) => !known.has(id));
    if (missing.length) throw new HttpError(400, `Matériel inconnu : ${missing.join(', ')}`);
    return ids;
  }

  const parseRole = (role) => {
    if (!ROLES.includes(role)) throw new HttpError(400, 'Rôle invalide (admin ou user)');
    return role;
  };

  function saveAccess(userId, perms, deviceIds) {
    const keys = Object.keys(perms);
    if (keys.length) {
      db.prepare(`UPDATE users SET ${keys.map((k) => `perm_${k} = ?`).join(', ')} WHERE id = ?`)
        .run(...keys.map((k) => (perms[k] ? 1 : 0)), userId);
    }
    if (deviceIds !== undefined) {
      db.prepare('DELETE FROM user_devices WHERE user_id = ?').run(userId);
      const ins = db.prepare('INSERT INTO user_devices (user_id, device_id) VALUES (?, ?)');
      for (const id of deviceIds) ins.run(userId, id);
    }
  }

  const deviceIdsFrom = (body) => parseDeviceIds(body.deviceIds !== undefined ? body.deviceIds : body.device_ids);

  api.get('/users', admin, wrap(() => db.prepare('SELECT * FROM users ORDER BY username').all().map(serializeUser)));

  api.post('/users', admin, wrap((req, res) => {
    const body = req.body || {};
    const username = String(body.username ?? '').trim();
    const password = String(body.password ?? '');
    const role = parseRole(String(body.role ?? 'user'));
    if (!/^[\w.@-]{3,50}$/.test(username)) throw new HttpError(400, "Identifiant invalide (3 à 50 caractères : lettres, chiffres, . _ - @)");
    if (password.length < 8) throw new HttpError(400, 'Mot de passe : 8 caractères minimum');
    const perms = parsePermissions(body.permissions);
    const deviceIds = deviceIdsFrom(body);
    if (db.prepare('SELECT 1 FROM users WHERE username = ?').get(username)) throw new HttpError(409, 'Identifiant déjà utilisé');
    const id = transaction(db, () => {
      const info = db.prepare('INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)')
        .run(username, hashPassword(password), role, Date.now());
      const newId = Number(info.lastInsertRowid);
      saveAccess(newId, perms, deviceIds);
      return newId;
    });
    res.status(201);
    return serializeUser(getUserOr404(id));
  }));

  const adminCount = () => db.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin'").get().n;

  api.put('/users/:id', admin, wrap((req) => {
    const u = getUserOr404(req.params.id);
    const body = req.body || {};
    const role = body.role === undefined ? undefined : parseRole(String(body.role));
    const perms = parsePermissions(body.permissions);
    const deviceIds = deviceIdsFrom(body);
    const { password } = body;
    if (password !== undefined && password !== '' && String(password).length < 8) {
      throw new HttpError(400, 'Mot de passe : 8 caractères minimum');
    }
    if (role && u.role === 'admin' && role !== 'admin' && adminCount() <= 1) {
      throw new HttpError(400, 'Il doit rester au moins un administrateur');
    }
    transaction(db, () => {
      if (role) db.prepare('UPDATE users SET role = ? WHERE id = ?').run(role, u.id);
      saveAccess(u.id, perms, deviceIds);
      if (password !== undefined && password !== '') {
        db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(String(password)), u.id);
        db.prepare('DELETE FROM sessions WHERE user_id = ?').run(u.id);
      }
    });
    if (password !== undefined && password !== '') twoFactor.dropUserChallenges(u.id); // étape 2 en cours : ancien mot de passe
    auth.changed(); // droits relus (et connexions fermées si les sessions ont été supprimées)
    return serializeUser(getUserOr404(u.id));
  }));

  api.delete('/users/:id', admin, wrap((req) => {
    const u = getUserOr404(req.params.id);
    if (u.id === req.user.id) throw new HttpError(400, 'Impossible de supprimer votre propre compte');
    if (u.role === 'admin' && adminCount() <= 1) throw new HttpError(400, 'Il doit rester au moins un administrateur');
    db.prepare('DELETE FROM users WHERE id = ?').run(u.id); // sessions, user_devices, recovery_codes : ON DELETE CASCADE
    twoFactor.dropUserChallenges(u.id);
    auth.changed();
    return { ok: true };
  }));

  /** Réinitialise la 2FA : le compte devra la reconfigurer à sa prochaine connexion ; ses sessions sont fermées. */
  api.post('/users/:id/reset-2fa', admin, wrap((req) => {
    const u = getUserOr404(req.params.id);
    twoFactor.reset(u.id);
    auth.changed(); // connexions temps réel de ce compte fermées
    return serializeUser(getUserOr404(u.id));
  }));

  /** Lève le blocage de connexion d'un compte (et des adresses bloquées par ses échecs). */
  api.post('/users/:id/unlock', admin, wrap((req) => {
    const u = getUserOr404(req.params.id);
    guard.unlock({ username: u.username });
    return serializeUser(getUserOr404(u.id));
  }));

  /* -------------------- Erreurs -------------------- */

  api.use((req, res) => res.status(404).json({ error: 'Route inconnue' }));
  // eslint-disable-next-line no-unused-vars
  api.use((err, req, res, next) => {
    if (err instanceof HttpError) return res.status(err.status).json({ error: err.message });
    if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'JSON invalide' });
    console.error(err);
    res.status(500).json({ error: 'Erreur interne' });
  });

  return api;
}

module.exports = { createApi, validateDevice };
