'use strict';

/**
 * Déconnexion automatique (src/sessionTimeout.js) : fermeture de la dernière page (WebSocket /ws),
 * rechargement, plusieurs onglets, session jamais utilisée, inactivité, signalement d'activité,
 * cookie de session non persistant. Les sessions sont créées directement (sans POST /api/auth/login,
 * qui peut exiger un second facteur) ; délais courts injectés par la configuration.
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
const { createAuth } = require('../src/auth');

const PASSWORD = 'motdepasse-test';
const baseCfg = {
  ...require('../src/config'),
  httpHost: '127.0.0.1', httpPort: 0, httpsEnabled: false, trackerHost: '127.0.0.1',
  tcpEnabled: false, udpEnabled: false, dbPath: ':memory:', adminUsername: 'admin', adminPassword: PASSWORD,
  sessionSweepMs: 100,
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const quiet = { info() {}, warn() {}, error() {} };

async function waitFor(fn, timeout = 4000) {
  const t0 = Date.now();
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() - t0 > timeout) throw new Error('délai dépassé');
    await sleep(25);
  }
}

async function startServer(t, overrides) {
  const orig = { log: console.log, warn: console.warn };
  console.log = () => {}; console.warn = () => {};
  const app = start({ ...baseCfg, ...overrides });
  t.after(() => { app.stop(); Object.assign(console, orig); });
  app.manager.log = quiet;
  if (!app.server.listening) await once(app.server, 'listening');
  const port = app.server.address().port;

  /** Session créée comme à la connexion (même insertion que l'API), sans passer par le formulaire. */
  const newSession = (username = 'admin') => {
    const user = app.db.prepare('SELECT * FROM users WHERE username = ?').get(username);
    // Double authentification considérée comme configurée (l'API l'exige ; hors sujet ici)
    const columns = app.db.prepare('PRAGMA table_info(users)').all().map((c) => c.name);
    if (columns.includes('totp_enabled')) app.db.prepare('UPDATE users SET totp_enabled = 1 WHERE id = ?').run(user.id);
    const result = typeof app.auth.createSession === 'function'
      ? app.auth.createSession(user)
      : app.auth.login(username, PASSWORD);
    return result.token;
  };
  const row = (token) => app.db.prepare('SELECT * FROM sessions WHERE token = ?').get(token);

  /** Ouvre une « page » : WebSocket /ws avec le cookie de session ; messages et fermeture collectés. */
  async function openPage(token) {
    const ws = new WebSocket(`ws://127.0.0.1:${port}/ws`, { headers: { Cookie: `tl_session=${token}` } });
    ws.messages = [];
    ws.on('message', (d) => ws.messages.push(JSON.parse(String(d))));
    ws.closed = new Promise((resolve) => ws.on('close', (code, reason) => resolve({ code, reason: String(reason) })));
    await once(ws, 'open');
    return ws;
  }
  const closePage = async (ws) => { ws.close(); await ws.closed; };

  return { app, port, newSession, row, openPage, closePage };
}

test('fermeture de la page : session supprimée après le délai, rechargement et onglets conservés', async (t) => {
  const s = await startServer(t, { pageCloseLogoutSeconds: 1, idleTimeoutMinutes: 0 });

  await t.test('fermeture du seul WebSocket -> session supprimée après le délai', async () => {
    const token = s.newSession();
    const ws = await s.openPage(token);
    await waitFor(() => s.row(token).detached_at === null);
    assert.equal(s.app.sessionTimeout.openPages(token), 1);
    const closedAt = Date.now();
    await s.closePage(ws);
    await waitFor(() => s.row(token)?.detached_at > 0);
    assert.ok(s.row(token), 'pas de suppression immédiate');
    await waitFor(() => !s.row(token));
    assert.ok(Date.now() - closedAt >= 900, 'supprimée après le délai seulement');
    // La session n'est plus utilisable
    const res = await fetch(`http://127.0.0.1:${s.port}/api/auth/me`, { headers: { Cookie: `tl_session=${token}` } });
    assert.equal(res.status, 401);
  });

  await t.test('rechargement (fermeture puis reconnexion rapide) -> session conservée', async () => {
    const token = s.newSession();
    const ws = await s.openPage(token);
    await s.closePage(ws);
    await sleep(300);
    const ws2 = await s.openPage(token);
    await sleep(1800);
    assert.ok(s.row(token), 'session conservée');
    assert.equal(s.row(token).detached_at, null);
    await s.closePage(ws2);
  });

  await t.test('deux onglets, un fermé -> session conservée ; le second fermé -> supprimée', async () => {
    const token = s.newSession();
    const a = await s.openPage(token);
    const b = await s.openPage(token);
    assert.equal(s.app.sessionTimeout.openPages(token), 2);
    await s.closePage(a);
    await sleep(1800);
    assert.ok(s.row(token), 'session conservée tant qu\'un onglet est ouvert');
    assert.equal(s.row(token).detached_at, null);
    const ok = await fetch(`http://127.0.0.1:${s.port}/api/auth/me`, { headers: { Cookie: `tl_session=${token}` } });
    assert.equal(ok.status, 200);
    await s.closePage(b);
    await waitFor(() => !s.row(token));
  });

  await t.test('aucune page connectée après la création -> session supprimée après le délai', async () => {
    const token = s.newSession();
    const r = s.row(token);
    assert.ok(r.detached_at > 0, 'detached_at renseigné à la création');
    assert.ok(r.last_activity_at > 0, 'last_activity_at renseigné à la création');
    await sleep(400);
    assert.ok(s.row(token), 'pas avant le délai');
    await waitFor(() => !s.row(token));
  });
});

test('reconnexion refusée quand le délai est dépassé avant le nettoyage', async (t) => {
  const s = await startServer(t, { pageCloseLogoutSeconds: 1, idleTimeoutMinutes: 0, sessionSweepMs: 60000 });
  const token = s.newSession();
  // Détachée depuis plus que le délai, nettoyage pas encore passé : la page est fermée tout de suite
  s.app.db.prepare('UPDATE sessions SET detached_at = ? WHERE token = ?').run(Date.now() - 5000, token);
  const ws = await s.openPage(token);
  const closed = await ws.closed;
  assert.equal(closed.code, 4001);
  assert.equal(closed.reason, 'page_closed');
  assert.deepEqual(ws.messages.at(-1), { type: 'logout', reason: 'page_closed' });
  assert.equal(s.row(token), undefined);
});

test('inactivité : session supprimée et page fermée avec la raison ; activité signalée = conservée', async (t) => {
  // 0,02 min = 1,2 s
  const s = await startServer(t, { pageCloseLogoutSeconds: 0, idleTimeoutMinutes: 0.02 });

  await t.test('/api/server expose les délais', async () => {
    const token = s.newSession();
    const res = await fetch(`http://127.0.0.1:${s.port}/api/server`, { headers: { Cookie: `tl_session=${token}` } });
    assert.equal(res.status, 200);
    assert.deepEqual((await res.json()).session, { idleTimeoutMinutes: 0.02, pageCloseLogoutSeconds: 0 });
  });

  await t.test('sans activité -> supprimée, WebSocket fermé (4001, idle) après le message logout', async () => {
    const token = s.newSession();
    const ws = await s.openPage(token);
    const t0 = Date.now();
    const closed = await ws.closed;
    assert.ok(Date.now() - t0 >= 900, 'pas avant le délai');
    assert.equal(closed.code, 4001);
    assert.equal(closed.reason, 'idle');
    assert.deepEqual(ws.messages.find((m) => m.type === 'logout'), { type: 'logout', reason: 'idle' });
    assert.equal(s.row(token), undefined);
  });

  await t.test('messages activity -> session conservée au-delà du délai, puis supprimée sans activité', async () => {
    const token = s.newSession();
    const ws = await s.openPage(token);
    const until = Date.now() + 3000;
    while (Date.now() < until) {
      ws.send(JSON.stringify({ type: 'activity' }));
      await sleep(300);
    }
    assert.ok(s.row(token), 'session conservée grâce à l\'activité');
    assert.equal(ws.readyState, WebSocket.OPEN);
    // Messages quelconques ou invalides : ne comptent pas comme activité
    const stopAt = Date.now();
    const noise = setInterval(() => { if (ws.readyState === 1) { ws.send('pas du JSON'); ws.send('{"type":"autre"}'); } }, 200);
    const closed = await ws.closed;
    clearInterval(noise);
    assert.ok(Date.now() - stopAt >= 900);
    assert.equal(closed.reason, 'idle');
    assert.equal(s.row(token), undefined);
  });

  await t.test('les requêtes HTTP ne comptent pas comme activité', async () => {
    const token = s.newSession();
    const before = s.row(token).last_activity_at;
    await fetch(`http://127.0.0.1:${s.port}/api/devices`, { headers: { Cookie: `tl_session=${token}` } });
    assert.equal(s.row(token).last_activity_at, before);
    await waitFor(() => !s.row(token));
  });
});

test('délais à 0 : aucune suppression automatique', async (t) => {
  const s = await startServer(t, { pageCloseLogoutSeconds: 0, idleTimeoutMinutes: 0 });
  const token = s.newSession();
  const ws = await s.openPage(token);
  await s.closePage(ws);
  await sleep(600);
  assert.ok(s.row(token));
});

test('cookie de session sans Max-Age (HTTP et HTTPS)', () => {
  const db = openDatabase(':memory:');
  const auth = createAuth(db, { ...baseCfg, secureCookies: false });
  const header = (encrypted) => {
    let value = null;
    auth.setCookie({ req: { socket: { encrypted } }, setHeader: (k, v) => { value = v; } }, 'jeton');
    return value;
  };
  const http = header(false);
  assert.match(http, /^tl_session=jeton; /);
  assert.doesNotMatch(http, /Max-Age|Expires/i);
  assert.match(http, /HttpOnly/);
  const tls = header(true);
  assert.match(tls, /^__Host-tl_session=jeton; /);
  assert.match(tls, /Secure/);
  assert.doesNotMatch(tls, /Max-Age|Expires/i);
  db.close();
});

test('migration : colonnes ajoutées aux sessions existantes', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-session-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'ancienne.db');
  const old = new DatabaseSync(file);
  old.exec(`CREATE TABLE sessions (token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires_at INTEGER NOT NULL);
    INSERT INTO sessions VALUES ('ancien', 1, ${Date.now() + 3600000});`);
  old.close();
  const t0 = Date.now();
  const db = openDatabase(file);
  const r = db.prepare('SELECT * FROM sessions WHERE token = ?').get('ancien');
  assert.ok(r.detached_at >= t0);
  assert.ok(r.last_activity_at >= t0);
  db.close();
});
