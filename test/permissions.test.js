'use strict';

/**
 * Modèle d'accès : administrateur + utilisateurs avec permissions et trackers attribués.
 * Contrôles côté API et WebSocket, et migration des anciens rôles viewer/operator/admin.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { once } = require('node:events');
const { DatabaseSync } = require('node:sqlite');
const WebSocket = require('ws');
const { start } = require('../src/index');
const { openDatabase } = require('../src/db');
const { createAuth, hashPassword } = require('../src/auth');

const cfg = {
  ...require('../src/config'),
  httpHost: '127.0.0.1', httpPort: 0, httpsHost: '127.0.0.1', httpsPort: 0, trackerHost: '127.0.0.1', tcpPort: 0, udpPort: 0,
  dbPath: ':memory:', adminUsername: 'admin', adminPassword: 'motdepasse-test',
};
const quiet = { info() {}, warn() {}, error() {} };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitFor(fn, timeout = 3000) {
  const t0 = Date.now();
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() - t0 > timeout) throw new Error('délai dépassé');
    await sleep(20);
  }
}

/** Démarre une instance isolée (base en mémoire) et retourne des clients HTTP. */
async function startServer(t) {
  const origLog = console.log;
  console.log = () => {};
  const app = start(cfg);
  t.after(() => { app.stop(); console.log = origLog; });
  app.manager.log = quiet;
  app.manager.failures.log = quiet;
  if (!app.server.listening) await once(app.server, 'listening');
  const port = app.server.address().port;
  const base = `http://127.0.0.1:${port}/api`;

  async function login(username, password) {
    const r = await fetch(`${base}/auth/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username, password }) });
    assert.equal(r.status, 200, `connexion de ${username}`);
    const cookie = r.headers.get('set-cookie').split(';')[0];
    const call = async (p, method = 'GET', body) => {
      const res = await fetch(base + p, { method, headers: { Cookie: cookie, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
      const text = await res.text();
      let data = text;
      try { data = JSON.parse(text); } catch { /* CSV */ }
      return { status: res.status, data };
    };
    return { cookie, call };
  }

  /** Client WebSocket qui mémorise les messages reçus. */
  async function wsClient(cookie) {
    const ws = new WebSocket(`ws://127.0.0.1:${port}/ws`, { headers: { Cookie: cookie } });
    const messages = [];
    ws.on('message', (m) => messages.push(JSON.parse(m)));
    ws.closed = once(ws, 'close');
    await once(ws, 'open');
    t.after(() => ws.terminate());
    return { ws, messages };
  }

  const admin = await login('admin', 'motdepasse-test');
  return { app, base, login, wsClient, admin };
}

const deviceBody = (name, imei) => ({ name, imei, transport: 'tcp', codec: '8E' });

test('permissions : trackers attribués, commandes, gestion des matériels et des utilisateurs', async (t) => {
  const { app, base, login, admin } = await startServer(t);

  const A = (await admin.call('/devices', 'POST', deviceBody('Alpha', '356307042441001'))).data;
  const B = (await admin.call('/devices', 'POST', deviceBody('Bravo', '356307042441002'))).data;
  const C = (await admin.call('/devices', 'POST', deviceBody('Charlie', '356307042441003'))).data;

  // Validation de la création d'utilisateur
  assert.equal((await admin.call('/users', 'POST', { username: 'x1', password: 'motdepasse1', role: 'viewer' })).status, 400);
  assert.equal((await admin.call('/users', 'POST', { username: 'x1', password: 'motdepasse1', role: 'user', permissions: { pirate: true } })).status, 400);
  assert.equal((await admin.call('/users', 'POST', { username: 'x1', password: 'motdepasse1', role: 'user', deviceIds: [9999] })).status, 400);

  // Utilisateur restreint au seul tracker A, sans permission
  const created = await admin.call('/users', 'POST', { username: 'restreint', password: 'restreint123', role: 'user', permissions: {}, deviceIds: [A.id] });
  assert.equal(created.status, 201);
  assert.equal(created.data.role, 'user');
  assert.deepEqual(created.data.deviceIds, [A.id]);
  assert.equal(created.data.permissions.send_commands, false);
  const userId = created.data.id;

  const r = await login('restreint', 'restreint123');
  const me = (await r.call('/auth/me')).data.user;
  assert.equal(me.role, 'user');
  assert.deepEqual(me.permissions, { edit_devices: false, send_commands: false, manage_devices: false, view_failures: false, all_devices: false });
  const adminMe = (await admin.call('/auth/me')).data.user;
  assert.equal(adminMe.role, 'admin');
  assert.ok(Object.values(adminMe.permissions).every(Boolean), 'admin : toutes les permissions');

  // Ne voit que A ; 404 (et non 403) sur les autres
  assert.deepEqual((await r.call('/devices')).data.map((d) => d.id), [A.id]);
  assert.equal((await r.call(`/devices/${A.id}`)).status, 200);
  assert.equal((await r.call(`/devices/${A.id}/positions?from=0`)).status, 200);
  assert.equal((await r.call(`/devices/${A.id}/positions.csv?from=0`)).status, 200);
  assert.equal((await r.call(`/devices/${A.id}/commands`)).status, 200);
  for (const p of ['', '/positions?from=0', '/positions.csv?from=0', '/commands']) {
    assert.equal((await r.call(`/devices/${B.id}${p}`)).status, 404, `B${p}`);
    assert.equal((await r.call(`/devices/9999${p}`)).status, 404, `inexistant${p}`);
  }

  // Lecture seule : ni commandes, ni modification, ni ajout/suppression, ni journal, ni utilisateurs
  assert.equal((await r.call(`/devices/${A.id}/commands`, 'POST', { command: 'getgps' })).status, 403);
  assert.equal((await r.call(`/devices/${A.id}`, 'PUT', { name: 'Renommé' })).status, 403);
  assert.equal((await r.call('/devices', 'POST', deviceBody('Delta', '356307042441004'))).status, 403);
  assert.equal((await r.call(`/devices/${A.id}`, 'DELETE')).status, 403);
  assert.equal((await r.call('/connection-failures')).status, 403);
  assert.equal((await r.call('/users')).status, 403);
  assert.equal((await r.call('/users', 'POST', { username: 'pirate', password: 'pirate1234', role: 'admin' })).status, 403);
  assert.equal((await r.call(`/users/${userId}`, 'PUT', { role: 'admin' })).status, 403);
  assert.equal((await r.call(`/users/${userId}`, 'DELETE')).status, 403);

  // Permission send_commands accordée : effective sans reconnexion, seulement sur ses trackers
  assert.equal((await admin.call(`/users/${userId}`, 'PUT', { permissions: { send_commands: true } })).status, 200);
  const sent = await r.call(`/devices/${A.id}/commands`, 'POST', { command: 'getgps' });
  assert.equal(sent.status, 201);
  assert.equal(sent.data.user, 'restreint');
  assert.equal((await r.call(`/devices/${B.id}/commands`, 'POST', { command: 'getgps' })).status, 404);
  assert.equal((await r.call(`/devices/${A.id}/commands/${sent.data.id}`, 'DELETE')).status, 200);

  // edit_devices : modification de ses trackers uniquement
  await admin.call(`/users/${userId}`, 'PUT', { permissions: { edit_devices: true } });
  assert.equal((await r.call(`/devices/${A.id}`, 'PUT', { name: 'Alpha 2' })).data.name, 'Alpha 2');
  assert.equal((await r.call(`/devices/${B.id}`, 'PUT', { name: 'Bravo 2' })).status, 404);

  // Retrait d'accès : immédiat, sans reconnexion
  assert.deepEqual((await admin.call(`/users/${userId}`, 'PUT', { deviceIds: [] })).data.deviceIds, []);
  assert.deepEqual((await r.call('/devices')).data, []);
  assert.equal((await r.call(`/devices/${A.id}`)).status, 404);
  assert.equal((await r.call(`/devices/${A.id}/commands`, 'POST', { command: 'getgps' })).status, 404);

  // all_devices : voit tout
  await admin.call(`/users/${userId}`, 'PUT', { permissions: { all_devices: true } });
  assert.equal((await r.call('/devices')).data.length, 3);
  await admin.call(`/users/${userId}`, 'PUT', { permissions: { all_devices: false }, deviceIds: [A.id, B.id] });
  assert.deepEqual((await r.call('/devices')).data.map((d) => d.id).sort(), [A.id, B.id].sort());

  // manage_devices sans all_devices : le créateur voit et peut supprimer le tracker qu'il ajoute
  const cr = await admin.call('/users', 'POST', { username: 'createur', password: 'createur123', role: 'user', permissions: { manage_devices: true } });
  assert.equal(cr.status, 201);
  const c = await login('createur', 'createur123');
  assert.deepEqual((await c.call('/devices')).data, []);
  const D = await c.call('/devices', 'POST', deviceBody('Delta', '356307042441004'));
  assert.equal(D.status, 201);
  assert.deepEqual((await c.call('/devices')).data.map((d) => d.id), [D.data.id]);
  assert.deepEqual((await admin.call(`/users`)).data.find((u) => u.username === 'createur').deviceIds, [D.data.id]);
  assert.equal((await r.call(`/devices/${D.data.id}`)).status, 404, 'invisible pour un autre utilisateur restreint');
  assert.equal((await c.call(`/devices/${D.data.id}`, 'PUT', { name: 'x' })).status, 403, 'pas edit_devices');
  assert.equal((await c.call(`/devices/${C.id}`, 'DELETE')).status, 404, 'suppression hors de ses trackers');
  assert.equal((await c.call(`/devices/${D.data.id}`, 'DELETE')).status, 200);
  assert.deepEqual((await c.call('/devices')).data, []);

  // Journal des connexions : masque les IMEI des trackers enregistrés non attribués, garde les inconnus
  for (const imei of [A.imei, B.imei, C.imei]) {
    app.manager.recordFailure({ transport: 'tcp', address: '10.0.0.1', kind: 'disabled', imei, message: 'refusé' });
  }
  app.manager.recordFailure({ transport: 'tcp', address: '10.0.0.2', kind: 'unknown_imei', imei: '111111111111111', message: 'refusé' });
  app.manager.recordFailure({ transport: 'tcp', address: '10.0.0.3', kind: 'empty', message: 'vide' });
  await admin.call(`/users/${userId}`, 'PUT', { permissions: { view_failures: true }, deviceIds: [A.id] });
  const visible = (await r.call('/connection-failures?hours=0')).data;
  const imeis = visible.items.map((f) => f.imei).sort();
  assert.deepEqual(imeis, [null, '111111111111111', A.imei].sort());
  assert.equal(visible.summary.find((s) => s.kind === 'disabled').entries, 1, 'résumé filtré lui aussi');
  assert.equal((await admin.call('/connection-failures?hours=0')).data.items.length, 5);
  const hiddenRow = (await admin.call('/connection-failures?hours=0')).data.items.find((f) => f.imei === B.imei);
  assert.equal((await r.call(`/connection-failures/${hiddenRow.id}`, 'DELETE')).status, 404);
  assert.equal((await r.call('/connection-failures?kind=disabled', 'DELETE')).data.deleted, 1, 'efface seulement ses lignes');
  assert.equal((await admin.call('/connection-failures?hours=0&kind=disabled')).data.items.length, 2);

  // Seul un administrateur gère les utilisateurs ; protections conservées
  const adminId = (await admin.call('/auth/me')).data.user.id;
  assert.equal((await admin.call(`/users/${adminId}`, 'PUT', { role: 'user' })).status, 400, 'dernier administrateur');
  assert.equal((await admin.call(`/users/${adminId}`, 'DELETE')).status, 400, 'pas d\'auto-suppression');
  await admin.call(`/users/${userId}`, 'PUT', { role: 'admin' });
  assert.equal((await r.call('/users')).status, 200, 'promu administrateur : effet immédiat');
  assert.equal((await r.call('/devices')).data.length, 3);
  await admin.call(`/users/${userId}`, 'PUT', { role: 'user' });
  assert.equal((await r.call('/users')).status, 403);

  // Changement de mot de passe par l'admin : sessions supprimées
  await admin.call(`/users/${userId}`, 'PUT', { password: 'nouveau-mdp-1' });
  assert.equal((await r.call('/devices')).status, 401);
  assert.equal((await fetch(`${base}/devices`)).status, 401);
});

test('WebSocket : diffusion filtrée selon les droits de chaque client', async (t) => {
  const { app, login, wsClient, admin } = await startServer(t);
  const A = (await admin.call('/devices', 'POST', deviceBody('Alpha', '356307042441001'))).data;
  const B = (await admin.call('/devices', 'POST', deviceBody('Bravo', '356307042441002'))).data;
  const C = (await admin.call('/devices', 'POST', deviceBody('Charlie', '356307042441003'))).data;
  const u = (await admin.call('/users', 'POST', { username: 'restreint', password: 'restreint123', role: 'user', deviceIds: [A.id] })).data;
  const r = await login('restreint', 'restreint123');

  const { ws, messages } = await wsClient(r.cookie);
  const adminWs = await wsClient(admin.cookie);
  const deviceEvents = (list, id) => list.filter((m) => m.type === 'device' && m.device.id === id);

  // Évènements « device » et « command »
  await admin.call(`/devices/${B.id}`, 'PUT', { name: 'Bravo 2' });
  await admin.call(`/devices/${B.id}/commands`, 'POST', { command: 'getver' });
  await admin.call(`/devices/${A.id}`, 'PUT', { name: 'Alpha 2' });
  await admin.call(`/devices/${A.id}/commands`, 'POST', { command: 'getgps' });
  await waitFor(() => messages.some((m) => m.type === 'command' && m.command.deviceId === A.id));
  await waitFor(() => adminWs.messages.some((m) => m.type === 'command' && m.command.deviceId === A.id));
  assert.equal(deviceEvents(messages, A.id).length, 1);
  assert.equal(deviceEvents(messages, B.id).length, 0, 'aucun évènement du tracker non attribué');
  assert.equal(messages.filter((m) => m.type === 'command' && m.command.deviceId === B.id).length, 0);
  assert.equal(deviceEvents(adminWs.messages, B.id).length, 1, 'l\'admin reçoit tout');

  // « failure » : réservé à view_failures
  app.manager.recordFailure({ transport: 'tcp', address: '10.0.0.2', kind: 'unknown_imei', imei: '111111111111111', message: 'refusé' });
  await waitFor(() => adminWs.messages.some((m) => m.type === 'failure'));
  assert.equal(messages.filter((m) => m.type === 'failure').length, 0);

  // Accès et permission accordés : profil + liste poussés sans reconnexion
  messages.length = 0;
  await admin.call(`/users/${u.id}`, 'PUT', { permissions: { view_failures: true }, deviceIds: [A.id, B.id] });
  const meMsg = await waitFor(() => messages.find((m) => m.type === 'me'));
  assert.equal(meMsg.user.permissions.view_failures, true);
  const snap = await waitFor(() => messages.find((m) => m.type === 'snapshot'));
  assert.deepEqual(snap.devices.map((d) => d.id).sort(), [A.id, B.id].sort());
  await admin.call(`/devices/${B.id}`, 'PUT', { name: 'Bravo 3' });
  await waitFor(() => deviceEvents(messages, B.id).length === 1);

  // Journal : IMEI d'un tracker non attribué masqué, IMEI inconnu transmis
  messages.length = 0;
  app.manager.recordFailure({ transport: 'tcp', address: '10.0.0.1', kind: 'disabled', imei: C.imei, message: 'refusé' });
  app.manager.recordFailure({ transport: 'tcp', address: '10.0.0.1', kind: 'disabled', imei: B.imei, message: 'refusé' });
  app.manager.recordFailure({ transport: 'tcp', address: '10.0.0.5', kind: 'unknown_imei', imei: '222222222222222', message: 'refusé' });
  await waitFor(() => messages.some((m) => m.type === 'failure' && m.failure.imei === '222222222222222'));
  assert.deepEqual(messages.filter((m) => m.type === 'failure').map((m) => m.failure.imei), [B.imei, '222222222222222']);

  // Retrait d'accès : effet immédiat sur le flux
  messages.length = 0;
  await admin.call(`/users/${u.id}`, 'PUT', { deviceIds: [A.id] });
  const snap2 = await waitFor(() => messages.find((m) => m.type === 'snapshot'));
  assert.deepEqual(snap2.devices.map((d) => d.id), [A.id]);
  await admin.call(`/devices/${B.id}`, 'PUT', { name: 'Bravo 4' });
  await admin.call(`/devices/${A.id}`, 'PUT', { name: 'Alpha 3' });
  await waitFor(() => deviceEvents(messages, A.id).length === 1);
  assert.equal(deviceEvents(messages, B.id).length, 0);

  // Suppression : seuls ceux qui voyaient le tracker reçoivent « deviceDeleted »
  await admin.call(`/devices/${C.id}`, 'DELETE');
  await admin.call(`/devices/${A.id}`, 'DELETE');
  await waitFor(() => messages.some((m) => m.type === 'deviceDeleted' && m.id === A.id));
  assert.equal(messages.filter((m) => m.type === 'deviceDeleted' && m.id === C.id).length, 0);
  assert.ok(adminWs.messages.some((m) => m.type === 'deviceDeleted' && m.id === C.id));

  // Utilisateur supprimé : sa connexion temps réel est fermée
  await admin.call(`/users/${u.id}`, 'DELETE');
  const [code] = await ws.closed;
  assert.equal(code, 4001);
  assert.equal(adminWs.ws.readyState, WebSocket.OPEN);
});

test('migration : anciens rôles viewer/operator/admin convertis sans perte', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-migration-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const dbPath = path.join(dir, 'ancienne.db');

  // Base au format précédent (table users avec CHECK viewer/operator/admin)
  const old = new DatabaseSync(dbPath);
  old.exec(`PRAGMA foreign_keys = ON;
    CREATE TABLE users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE COLLATE NOCASE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
      created_at INTEGER NOT NULL,
      last_login INTEGER
    );
    CREATE TABLE sessions (
      token TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL
    );
    CREATE TABLE devices (
      id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, imei TEXT NOT NULL UNIQUE,
      model TEXT NOT NULL DEFAULT 'FMM920', transport TEXT NOT NULL DEFAULT 'tcp', codec TEXT NOT NULL DEFAULT '8E',
      phone TEXT, description TEXT, color TEXT NOT NULL DEFAULT '#2563eb', enabled INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL, last_seen INTEGER, last_ip TEXT, last_transport TEXT, last_codec TEXT,
      last_fix_time INTEGER, last_lat REAL, last_lng REAL, last_altitude INTEGER, last_angle INTEGER,
      last_satellites INTEGER, last_speed INTEGER, last_io TEXT
    );
    CREATE TABLE commands (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
      user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
      command TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'answered', 'timeout', 'cancelled')),
      response TEXT, created_at INTEGER NOT NULL, sent_at INTEGER, answered_at INTEGER
    );`);
  const now = Date.now();
  const insUser = old.prepare('INSERT INTO users (id, username, password_hash, role, created_at, last_login) VALUES (?, ?, ?, ?, ?, ?)');
  insUser.run(1, 'chef', hashPassword('chef-mdp-123'), 'admin', now, now);
  insUser.run(2, 'opera', hashPassword('opera-mdp-123'), 'operator', now, null);
  insUser.run(5, 'lecteur', hashPassword('lecteur-mdp-1'), 'viewer', now, now - 1000);
  old.prepare("INSERT INTO devices (id, name, imei, created_at) VALUES (1, 'Camion', '356307042441013', ?)").run(now);
  old.prepare("INSERT INTO commands (device_id, user_id, command, status, created_at) VALUES (1, 2, 'getgps', 'answered', ?)").run(now);
  const insSession = old.prepare('INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)');
  insSession.run('jeton-lecteur', 5, now + 3600e3);
  insSession.run('jeton-opera', 2, now + 3600e3);
  old.close();

  // Ouverture par la version actuelle : migration
  const db = openDatabase(dbPath);
  const users = db.prepare('SELECT * FROM users ORDER BY id').all().map((u) => ({ ...u }));
  assert.deepEqual(users.map((u) => [u.id, u.username, u.role]), [[1, 'chef', 'admin'], [2, 'opera', 'user'], [5, 'lecteur', 'user']]);
  const perms = (u) => [u.perm_edit_devices, u.perm_send_commands, u.perm_manage_devices, u.perm_view_failures, u.perm_all_devices];
  assert.deepEqual(perms(users[1]), [1, 1, 1, 1, 1], 'operator -> toutes les permissions');
  assert.deepEqual(perms(users[2]), [0, 0, 0, 0, 1], 'viewer -> lecture seule, tous les trackers');
  assert.equal(users[2].last_login, now - 1000);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM sessions').get().n, 2, 'sessions conservées');
  assert.equal(db.prepare('SELECT user_id FROM commands').get().user_id, 2, 'historique des commandes conservé');
  assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(), []);
  assert.equal(db.prepare('PRAGMA foreign_keys').get().foreign_keys, 1, 'clés étrangères réactivées');
  assert.match(db.prepare("SELECT sql FROM sqlite_master WHERE name = 'users'").get().sql, /'admin', 'user'/);
  assert.ok(db.prepare("SELECT 1 FROM sqlite_master WHERE name = 'user_devices'").get());
  assert.equal(db.prepare("SELECT 1 FROM sqlite_master WHERE name = 'users_new'").get(), undefined);
  assert.throws(() => db.prepare("INSERT INTO users (username, password_hash, role, created_at) VALUES ('x', 'h', 'viewer', 0)").run());

  // Les sessions existantes restent valides, avec les droits convertis
  const auth = createAuth(db, { ...cfg, sessionTtlHours: 1 });
  const viewer = auth.userFromToken('jeton-lecteur');
  assert.equal(viewer.username, 'lecteur');
  assert.equal(viewer.role, 'user');
  assert.equal(viewer.permissions.all_devices, true);
  assert.equal(viewer.permissions.send_commands, false);
  assert.equal(auth.userFromToken('jeton-opera').permissions.send_commands, true);
  assert.ok(auth.login('chef', 'chef-mdp-123'), 'mot de passe conservé');

  // Suppression en cascade toujours active après reconstruction de la table
  db.prepare('INSERT INTO user_devices (user_id, device_id) VALUES (5, 1)').run();
  const schemaBefore = db.prepare("SELECT name, sql FROM sqlite_master ORDER BY name").all().map((r) => ({ ...r }));
  const usersBefore = db.prepare('SELECT * FROM users ORDER BY id').all().map((u) => ({ ...u }));
  db.close();

  // Second démarrage : rien à faire
  const db2 = openDatabase(dbPath);
  assert.deepEqual(db2.prepare("SELECT name, sql FROM sqlite_master ORDER BY name").all().map((r) => ({ ...r })), schemaBefore);
  assert.deepEqual(db2.prepare('SELECT * FROM users ORDER BY id').all().map((u) => ({ ...u })), usersBefore);
  assert.equal(db2.prepare('SELECT COUNT(*) AS n FROM sessions').get().n, 3);
  db2.prepare('DELETE FROM users WHERE id = 5').run();
  assert.equal(db2.prepare('SELECT COUNT(*) AS n FROM user_devices').get().n, 0, 'cascade user_devices');
  assert.equal(db2.prepare('SELECT COUNT(*) AS n FROM sessions WHERE user_id = 5').get().n, 0, 'cascade sessions');
  db2.close();
});

test('schéma neuf : directement au nouveau format', () => {
  const db = openDatabase(':memory:');
  const cols = db.prepare('PRAGMA table_info(users)').all().map((c) => c.name);
  for (const p of ['edit_devices', 'send_commands', 'manage_devices', 'view_failures', 'all_devices']) assert.ok(cols.includes(`perm_${p}`));
  assert.ok(db.prepare("SELECT 1 FROM sqlite_master WHERE name = 'user_devices'").get());
  db.close();
});
