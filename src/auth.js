'use strict';

const crypto = require('node:crypto');

const ROLES = ['admin', 'operator', 'viewer'];
const ROLE_LEVEL = { viewer: 1, operator: 2, admin: 3 };
const COOKIE = 'tl_session';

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

function createAuth(db, config) {
  const ttlMs = config.sessionTtlHours * 3600 * 1000;

  const stmt = {
    userByName: db.prepare('SELECT * FROM users WHERE username = ?'),
    userCount: db.prepare('SELECT COUNT(*) AS n FROM users'),
    insertUser: db.prepare('INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)'),
    insertSession: db.prepare('INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)'),
    sessionUser: db.prepare(`SELECT u.id, u.username, u.role, s.expires_at FROM sessions s
      JOIN users u ON u.id = s.user_id WHERE s.token = ?`),
    deleteSession: db.prepare('DELETE FROM sessions WHERE token = ?'),
    purgeSessions: db.prepare('DELETE FROM sessions WHERE expires_at < ?'),
    touchLogin: db.prepare('UPDATE users SET last_login = ? WHERE id = ?'),
  };

  /** Crée le compte administrateur initial si la base est vide. */
  function ensureAdmin() {
    if (stmt.userCount.get().n > 0) return null;
    const password = config.adminPassword || crypto.randomBytes(9).toString('base64url');
    stmt.insertUser.run(config.adminUsername, hashPassword(password), 'admin', Date.now());
    return { username: config.adminUsername, password, generated: !config.adminPassword };
  }

  function login(username, password) {
    const user = stmt.userByName.get(String(username || ''));
    if (!user || !verifyPassword(String(password || ''), user.password_hash)) return null;
    const token = crypto.randomBytes(32).toString('base64url');
    stmt.insertSession.run(token, user.id, Date.now() + ttlMs);
    stmt.touchLogin.run(Date.now(), user.id);
    return { token, user: { id: user.id, username: user.username, role: user.role } };
  }

  function userFromToken(token) {
    if (!token) return null;
    const row = stmt.sessionUser.get(token);
    if (!row) return null;
    if (row.expires_at < Date.now()) {
      stmt.deleteSession.run(token);
      return null;
    }
    return { id: row.id, username: row.username, role: row.role };
  }

  function userFromRequest(req) {
    return userFromToken(parseCookies(req.headers.cookie)[COOKIE]);
  }

  function logout(req) {
    const token = parseCookies(req.headers.cookie)[COOKIE];
    if (token) stmt.deleteSession.run(token);
  }

  function setCookie(res, token) {
    const parts = [
      `${COOKIE}=${encodeURIComponent(token)}`,
      'Path=/',
      'HttpOnly',
      'SameSite=Strict',
      `Max-Age=${Math.floor(ttlMs / 1000)}`,
    ];
    if (config.secureCookies) parts.push('Secure');
    res.setHeader('Set-Cookie', parts.join('; '));
  }

  function clearCookie(res) {
    res.setHeader('Set-Cookie', `${COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0`);
  }

  /** Middleware : exige une session valide et un rôle minimal. */
  function require(minRole = 'viewer') {
    return (req, res, next) => {
      const user = userFromRequest(req);
      if (!user) return res.status(401).json({ error: 'Authentification requise' });
      if (ROLE_LEVEL[user.role] < ROLE_LEVEL[minRole]) {
        return res.status(403).json({ error: 'Droits insuffisants' });
      }
      req.user = user;
      next();
    };
  }

  setInterval(() => stmt.purgeSessions.run(Date.now()), 3600 * 1000).unref();

  return { ensureAdmin, login, logout, userFromRequest, setCookie, clearCookie, require };
}

module.exports = { createAuth, hashPassword, verifyPassword, ROLES, ROLE_LEVEL };
