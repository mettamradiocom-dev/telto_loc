'use strict';

const express = require('express');
const { hashPassword, verifyPassword, ROLES } = require('./auth');
const { serializeCommand } = require('./deviceManager');
const { describeIo, IO } = require('./teltonika/ioElements');
const { KINDS } = require('./failureLog');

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

  const viewer = auth.require('viewer');
  const operator = auth.require('operator');
  const admin = auth.require('admin');

  const wrap = (fn) => (req, res, next) => {
    try {
      const r = fn(req, res);
      if (r !== undefined) res.json(r);
    } catch (e) {
      next(e);
    }
  };

  /* -------------------- Authentification -------------------- */

  api.post('/auth/login', wrap((req, res) => {
    const result = auth.login(req.body?.username, req.body?.password);
    if (!result) throw new HttpError(401, 'Identifiant ou mot de passe incorrect');
    auth.setCookie(res, result.token);
    return { user: result.user };
  }));

  api.post('/auth/logout', wrap((req, res) => {
    auth.logout(req);
    auth.clearCookie(res);
    return { ok: true };
  }));

  api.get('/auth/me', viewer, wrap((req) => ({ user: req.user })));

  api.post('/auth/password', viewer, wrap((req) => {
    const { current, next } = req.body || {};
    const row = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(req.user.id);
    if (!verifyPassword(String(current || ''), row.password_hash)) throw new HttpError(400, 'Mot de passe actuel incorrect');
    if (String(next || '').length < 8) throw new HttpError(400, 'Le nouveau mot de passe doit faire au moins 8 caractères');
    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(String(next)), req.user.id);
    return { ok: true };
  }));

  /* -------------------- Informations serveur -------------------- */

  api.get('/server', viewer, wrap(() => ({
    publicHost: config.publicHost,
    tcp: { enabled: config.tcpEnabled, port: config.tcpPort },
    udp: { enabled: config.udpEnabled, port: config.udpPort },
    offlineAfterSeconds: config.offlineAfterSeconds,
    retentionDays: config.retentionDays,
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

  const getDeviceOr404 = (id) => {
    const d = db.prepare('SELECT * FROM devices WHERE id = ?').get(Number(id));
    if (!d) throw new HttpError(404, 'Matériel introuvable');
    return d;
  };

  api.get('/devices', viewer, wrap(() => manager.getAll()));

  api.get('/devices/:id', viewer, wrap((req) => manager.serialize(getDeviceOr404(req.params.id))));

  api.post('/devices', operator, wrap((req, res) => {
    const d = validateDevice(req.body || {});
    if (db.prepare('SELECT 1 FROM devices WHERE imei = ?').get(d.imei)) throw new HttpError(409, 'Cet IMEI est déjà enregistré');
    const info = db.prepare(`INSERT INTO devices (name, imei, model, transport, codec, phone, description, color, enabled, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(d.name, d.imei, d.model, d.transport, d.codec, d.phone,
      d.description, d.color, d.enabled, Date.now());
    manager.failures.forgetImei(d.imei);
    const id = Number(info.lastInsertRowid);
    manager.emitDevice(id);
    res.status(201);
    return manager.getById(id);
  }));

  api.put('/devices/:id', operator, wrap((req) => {
    const existing = getDeviceOr404(req.params.id);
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

  api.delete('/devices/:id', admin, wrap((req) => {
    const d = getDeviceOr404(req.params.id);
    db.prepare('DELETE FROM devices WHERE id = ?').run(d.id);
    manager.emit('deviceDeleted', { id: d.id });
    return { ok: true };
  }));

  /* -------------------- Historique -------------------- */

  function queryPositions(req) {
    const d = getDeviceOr404(req.params.id);
    const to = parseTime(req.query.to, Date.now());
    const from = parseTime(req.query.from, to - 24 * 3600 * 1000);
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 5000, 1), 50000);
    const validOnly = req.query.all !== '1';
    const rows = db.prepare(`SELECT * FROM positions WHERE device_id = ? AND ts BETWEEN ? AND ?
      ${validOnly ? 'AND valid = 1' : ''} ORDER BY ts ASC LIMIT ?`).all(d.id, from, to, limit);
    return { device: d, from, to, rows };
  }

  api.get('/devices/:id/positions', viewer, wrap((req) => {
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

  api.get('/devices/:id/positions.csv', viewer, (req, res, next) => {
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

  api.get('/devices/:id/commands', viewer, wrap((req) => {
    const d = getDeviceOr404(req.params.id);
    return db.prepare(`SELECT c.*, u.username FROM commands c LEFT JOIN users u ON u.id = c.user_id
      WHERE c.device_id = ? ORDER BY c.id DESC LIMIT 100`).all(d.id).map(serializeCommand);
  }));

  api.post('/devices/:id/commands', operator, wrap((req, res) => {
    const d = getDeviceOr404(req.params.id);
    const text = String(req.body?.command ?? '').trim();
    if (!text || text.length > 512 || !/^[\x20-\x7e]+$/.test(text)) {
      throw new HttpError(400, 'Commande invalide (ASCII imprimable, 512 caractères max.)');
    }
    res.status(201);
    return serializeCommand(manager.queueCommand(d.id, req.user.id, text));
  }));

  api.delete('/devices/:id/commands/:cmdId', operator, wrap((req) => {
    const d = getDeviceOr404(req.params.id);
    const r = db.prepare(`UPDATE commands SET status = 'cancelled' WHERE id = ? AND device_id = ? AND status = 'pending'`)
      .run(Number(req.params.cmdId), d.id);
    if (!r.changes) throw new HttpError(400, 'Seules les commandes en attente peuvent être annulées');
    manager.emitCommand(Number(req.params.cmdId));
    return { ok: true };
  }));

  /* -------------------- Connexions échouées -------------------- */

  api.get('/connection-failures', operator, wrap((req) => {
    const hours = req.query.hours === undefined ? 24 : Math.max(parseInt(req.query.hours, 10) || 0, 0);
    const kind = req.query.kind || undefined;
    const transport = req.query.transport || undefined;
    if (kind && !KINDS[kind]) throw new HttpError(400, 'Type inconnu');
    if (transport && !['tcp', 'udp'].includes(transport)) throw new HttpError(400, 'Transport invalide');
    return {
      hours,
      kinds: Object.entries(KINDS).map(([id, k]) => ({ id, label: k.label, hint: k.hint })),
      ...manager.failures.list({ hours, kind, transport }),
    };
  }));

  api.delete('/connection-failures/:id', operator, wrap((req) => {
    if (!manager.failures.remove(Number(req.params.id))) throw new HttpError(404, 'Entrée introuvable');
    return { ok: true };
  }));

  api.delete('/connection-failures', operator, wrap((req) => {
    const kind = req.query.kind || undefined;
    if (kind && !KINDS[kind]) throw new HttpError(400, 'Type inconnu');
    return { ok: true, deleted: manager.failures.clear({ kind }) };
  }));

  /* -------------------- Utilisateurs -------------------- */

  const serializeUser = (u) => ({ id: u.id, username: u.username, role: u.role, createdAt: u.created_at, lastLogin: u.last_login });

  api.get('/users', admin, wrap(() => db.prepare('SELECT * FROM users ORDER BY username').all().map(serializeUser)));

  api.post('/users', admin, wrap((req, res) => {
    const username = String(req.body?.username ?? '').trim();
    const password = String(req.body?.password ?? '');
    const role = String(req.body?.role ?? 'viewer');
    if (!/^[\w.@-]{3,50}$/.test(username)) throw new HttpError(400, "Identifiant invalide (3 à 50 caractères : lettres, chiffres, . _ - @)");
    if (password.length < 8) throw new HttpError(400, 'Mot de passe : 8 caractères minimum');
    if (!ROLES.includes(role)) throw new HttpError(400, 'Rôle invalide');
    if (db.prepare('SELECT 1 FROM users WHERE username = ?').get(username)) throw new HttpError(409, 'Identifiant déjà utilisé');
    const info = db.prepare('INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)')
      .run(username, hashPassword(password), role, Date.now());
    res.status(201);
    return serializeUser(db.prepare('SELECT * FROM users WHERE id = ?').get(Number(info.lastInsertRowid)));
  }));

  const adminCount = () => db.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin'").get().n;

  api.put('/users/:id', admin, wrap((req) => {
    const u = db.prepare('SELECT * FROM users WHERE id = ?').get(Number(req.params.id));
    if (!u) throw new HttpError(404, 'Utilisateur introuvable');
    const { role, password } = req.body || {};
    if (role !== undefined) {
      if (!ROLES.includes(role)) throw new HttpError(400, 'Rôle invalide');
      if (u.role === 'admin' && role !== 'admin' && adminCount() <= 1) throw new HttpError(400, 'Il doit rester au moins un administrateur');
      db.prepare('UPDATE users SET role = ? WHERE id = ?').run(role, u.id);
    }
    if (password !== undefined && password !== '') {
      if (String(password).length < 8) throw new HttpError(400, 'Mot de passe : 8 caractères minimum');
      db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(String(password)), u.id);
      db.prepare('DELETE FROM sessions WHERE user_id = ? ').run(u.id);
    }
    return serializeUser(db.prepare('SELECT * FROM users WHERE id = ?').get(u.id));
  }));

  api.delete('/users/:id', admin, wrap((req) => {
    const u = db.prepare('SELECT * FROM users WHERE id = ?').get(Number(req.params.id));
    if (!u) throw new HttpError(404, 'Utilisateur introuvable');
    if (u.id === req.user.id) throw new HttpError(400, 'Impossible de supprimer votre propre compte');
    if (u.role === 'admin' && adminCount() <= 1) throw new HttpError(400, 'Il doit rester au moins un administrateur');
    db.prepare('DELETE FROM users WHERE id = ?').run(u.id);
    return { ok: true };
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
