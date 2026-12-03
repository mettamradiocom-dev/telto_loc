'use strict';

const crypto = require('node:crypto');
const { PERMISSION_COLUMNS } = require('./db');

/**
 * Modèle d'accès :
 *  - « admin » : tous les droits, tous les trackers, gestion des utilisateurs ;
 *  - « user »  : lecture seule sur ses trackers, plus les permissions cochées.
 */
const ROLES = ['admin', 'user'];
const PERMISSIONS = [...PERMISSION_COLUMNS]; // edit_devices, send_commands, manage_devices, view_failures, all_devices
const COOKIE = 'tl_session';
// Cookie des connexions HTTPS directes (Secure). Nom distinct : les cookies ne dépendent pas du port,
// et un navigateur refuse qu'une page HTTP remplace un cookie Secure de même nom ; sans cela, une
// connexion en HTTPS empêcherait ensuite toute connexion en HTTP sur le même hôte.
const SECURE_COOKIE = '__Host-tl_session';

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64);
  return `scrypt$${salt.toString('hex')}$${hash.toString('hex')}`;
}

function verifyPassword(password, stored) {
  const [algo, saltHex, hashHex] = String(stored).split('$');
  if (algo !== 'scrypt' || !saltHex || !hashHex) return false;
  const expected = Buffer.from(hashHex, 'hex');
  const actual = crypto.scryptSync(password, Buffer.from(saltHex, 'hex'), expected.length);
  return crypto.timingSafeEqual(expected, actual);
}

function parseCookies(header) {
  const out = {};
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

/** Permissions enregistrées d'une ligne users (sans tenir compte du rôle). */
function storedPermissions(row) {
  return Object.fromEntries(PERMISSIONS.map((p) => [p, row[`perm_${p}`] === 1]));
}

/** Utilisateur de session : rôle + permissions effectives (toutes pour un admin). */
function sessionUserFromRow(row) {
  const isAdmin = row.role === 'admin';
  const stored = storedPermissions(row);
  return {
    id: row.id,
    username: row.username,
    role: row.role,
    permissions: Object.fromEntries(PERMISSIONS.map((p) => [p, isAdmin || stored[p]])),
  };
}

/** perm : nom de permission ou « admin ». */
function hasPermission(user, perm) {
  if (!user) return false;
  if (user.role === 'admin') return true;
  if (perm === 'admin') return false;
  return !!user.permissions?.[perm];
}

function createAuth(db, config) {
  const ttlMs = config.sessionTtlHours * 3600 * 1000;
  const listeners = new Set();

  const stmt = {
    userByName: db.prepare('SELECT * FROM users WHERE username = ?'),
    userCount: db.prepare('SELECT COUNT(*) AS n FROM users'),
    insertAdmin: db.prepare("INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, 'admin', ?)"),
    // detached_at / last_activity_at = maintenant (déconnexion automatique, src/sessionTimeout.js) :
    // calculés par SQLite pour que toute création de session, quel que soit l'appelant, les initialise
    insertSession: db.prepare(`INSERT INTO sessions (token, user_id, expires_at, detached_at, last_activity_at)
      VALUES (?, ?, ?, CAST(unixepoch('subsec') * 1000 AS INTEGER), CAST(unixepoch('subsec') * 1000 AS INTEGER))`),
    sessionUser: db.prepare(`SELECT u.*, s.expires_at FROM sessions s
      JOIN users u ON u.id = s.user_id WHERE s.token = ?`),
    deleteSession: db.prepare('DELETE FROM sessions WHERE token = ?'),
    purgeSessions: db.prepare('DELETE FROM sessions WHERE expires_at < ?'),
    touchLogin: db.prepare('UPDATE users SET last_login = ? WHERE id = ?'),
    userDevices: db.prepare('SELECT device_id FROM user_devices WHERE user_id = ?'),
  };

  /** Crée le compte administrateur initial si la base est vide. */
  function ensureAdmin() {
    if (stmt.userCount.get().n > 0) return null;
    const password = config.adminPassword || crypto.randomBytes(9).toString('base64url');
    stmt.insertAdmin.run(config.adminUsername, hashPassword(password), Date.now());
    return { username: config.adminUsername, password, generated: !config.adminPassword };
  }

  function login(username, password) {
    const user = stmt.userByName.get(String(username || ''));
    if (!user || !verifyPassword(String(password || ''), user.password_hash)) return null;
    return createSession(user);
  }

  /**
   * Crée une session pour une ligne users déjà authentifiée (mot de passe et, via l'API,
   * second facteur vérifiés par l'appelant). Retourne { token, user }.
   */
  function createSession(user) {
    const token = crypto.randomBytes(32).toString('base64url');
    stmt.insertSession.run(token, user.id, Date.now() + ttlMs);
    stmt.touchLogin.run(Date.now(), user.id);
    return { token, user: sessionUserFromRow(user) };
  }

  /** Relu en base à chaque appel : une modification par l'administrateur s'applique tout de suite. */
  function userFromToken(token) {
    if (!token) return null;
    const row = stmt.sessionUser.get(token);
    if (!row) return null;
    if (row.expires_at < Date.now()) {
      stmt.deleteSession.run(token);
      return null;
    }
    return sessionUserFromRow(row);
  }

  /** Requête reçue directement en TLS (serveur HTTPS) : cookie Secure. */
  const isTls = (req) => Boolean(req?.socket?.encrypted);
  const tokenFromRequest = (req) => {
    const cookies = parseCookies(req.headers.cookie);
    // En HTTPS, le cookie Secure est prioritaire ; celui posé en HTTP reste accepté
    return (isTls(req) && cookies[SECURE_COOKIE]) || cookies[COOKIE] || null;
  };

  function userFromRequest(req) {
    return userFromToken(tokenFromRequest(req));
  }

  /**
   * Trackers visibles : { all: true } ou { all: false, ids: Set<number> }.
   * Admin et permission all_devices : tous ; sinon la liste attribuée.
   */
  function deviceAccess(user) {
    if (!user) return { all: false, ids: new Set() };
    if (hasPermission(user, 'all_devices')) return { all: true, ids: null };
    return { all: false, ids: new Set(stmt.userDevices.all(user.id).map((r) => r.device_id)) };
  }

  const canAccess = (access, deviceId) => access.all || access.ids.has(Number(deviceId));

  function logout(req) {
    const token = tokenFromRequest(req);
    if (token) {
      stmt.deleteSession.run(token);
      changed();
    }
  }

  /**
   * Pose le cookie de session. En HTTPS direct : cookie Secure « __Host-tl_session » ; en HTTP :
   * « tl_session », avec Secure seulement si SECURE_COOKIES=true (reverse proxy HTTPS).
   * Cookie de session du navigateur (sans Max-Age ni Expires) : il disparaît à la fermeture du
   * navigateur ; SESSION_TTL_HOURS reste la durée maximale côté serveur.
   */
  function setCookie(res, token) {
    const tlsReq = isTls(res.req);
    const parts = [
      `${tlsReq ? SECURE_COOKIE : COOKIE}=${encodeURIComponent(token)}`,
      'Path=/',
      'HttpOnly',
      'SameSite=Strict',
    ];
    if (tlsReq || config.secureCookies) parts.push('Secure');
    res.setHeader('Set-Cookie', parts.join('; '));
  }

  function clearCookie(res) {
    const expired = (name, secure) => `${name}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure ? '; Secure' : ''}`;
    if (isTls(res.req)) res.setHeader('Set-Cookie', [expired(SECURE_COOKIE, true), expired(COOKIE, config.secureCookies)]);
    else res.setHeader('Set-Cookie', expired(COOKIE, config.secureCookies));
  }

  /**
   * Middleware : exige une session valide et, si précisée, une permission
   * (« admin » ou un nom de PERMISSIONS). req.user et req.access sont renseignés.
   */
  function require(perm = null) {
    if (perm && perm !== 'admin' && !PERMISSIONS.includes(perm)) throw new Error(`Permission inconnue : ${perm}`);
    return (req, res, next) => {
      const user = userFromRequest(req);
      if (!user) return res.status(401).json({ error: 'Authentification requise' });
      if (perm && !hasPermission(user, perm)) return res.status(403).json({ error: 'Droits insuffisants' });
      req.user = user;
      req.access = deviceAccess(user);
      next();
    };
  }

  /**
   * À appeler après toute modification d'utilisateur, de session ou d'accès aux trackers :
   * les connexions temps réel relisent alors leurs droits (et se ferment si la session n'existe plus).
   */
  function changed() {
    for (const fn of listeners) {
      try { fn(); } catch (e) { console.error(e); }
    }
  }
  const onChange = (fn) => listeners.add(fn);

  setInterval(() => stmt.purgeSessions.run(Date.now()), 3600 * 1000).unref();

  return {
    ensureAdmin, login, createSession, logout, userFromToken, userFromRequest, tokenFromRequest, deviceAccess, canAccess,
    setCookie, clearCookie, require, changed, onChange,
  };
}

module.exports = {
  createAuth, hashPassword, verifyPassword, hasPermission, storedPermissions, sessionUserFromRow, ROLES, PERMISSIONS,
};
