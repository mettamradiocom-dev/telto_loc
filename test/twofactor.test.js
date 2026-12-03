'use strict';

/**
 * Double authentification obligatoire et limite des essais de connexion (API) :
 * configuration imposée, connexion avec TOTP, code faux, rejeu refusé, codes de secours à usage unique,
 * paramètres (régénération, changement d'authentificateur), réinitialisation par l'administrateur,
 * blocage après 5 échecs (429), déblocage, X-Forwarded-For accepté seulement depuis la boucle locale,
 * journal login_failed / login_locked dans /api/connection-failures.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const { once } = require('node:events');
const { start } = require('../src/index');
const { totp, timeStep } = require('../src/totp');
const { createLoginHelper, fetchRequester } = require('./helpers/login');

const cfg = {
  ...require('../src/config'),
  httpHost: '0.0.0.0', httpPort: 0, httpsEnabled: false, tcpEnabled: false, udpEnabled: false,
  trackerHost: '127.0.0.1', dbPath: ':memory:', adminUsername: 'admin', adminPassword: 'motdepasse-test',
  loginMaxAttempts: 5, loginLockMinutes: 15,
};
const quiet = { info() {}, warn() {}, error() {} };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const RECOVERY_RE = /^[a-z2-9]{4}-[a-z2-9]{4}$/;

/**
 * Code TOTP jamais utilisé pour ce compte : pas suivant dans la fenêtre tolérée (±1).
 * Juste avant un changement de pas de 30 s, on attend qu'il soit passé (le serveur pourrait sinon
 * compter un pas de plus que le test).
 */
async function nextCode(acc) {
  const ms = Date.now() % 30000;
  if (ms > 29000) await sleep(30000 - ms + 50);
  const now = timeStep();
  const step = Math.max(now - 1, acc.last + 1);
  if (step > now + 1) throw new Error('fenêtre épuisée pour ce compte');
  acc.last = step;
  return totp(acc.secret, { step });
}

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

  /** Requête API ; ip : adresse annoncée par X-Forwarded-For (prise en compte depuis 127.0.0.1). */
  async function call(path, { method = 'POST', body, cookie, ip, host = '127.0.0.1' } = {}) {
    const headers = { 'Content-Type': 'application/json' };
    if (cookie) headers.Cookie = cookie;
    if (ip) headers['X-Forwarded-For'] = ip;
    const r = await fetch(`http://${host}:${port}/api${path}`, { method, headers, body: body && JSON.stringify(body) });
    const text = await r.text();
    let data = text;
    try { data = JSON.parse(text); } catch { /* texte */ }
    const setCookie = r.headers.getSetCookie();
    return { status: r.status, data, text, headers: r.headers, cookie: setCookie.length ? setCookie[0].split(';')[0] : null };
  }
  const get = (path, cookie) => call(path, { method: 'GET', cookie });

  /** Configuration initiale de la 2FA d'un compte : { cookie, acc: { secret, last, recovery } }. */
  async function setup(username, password, ip) {
    const first = await call('/auth/login', { body: { username, password }, ip });
    assert.equal(first.status, 200, `mot de passe de ${username}`);
    assert.equal(first.data.step, 'setup');
    const acc = { secret: first.data.secret, last: -Infinity };
    const res = await call('/auth/login/setup', { body: { challenge: first.data.challenge, code: await nextCode(acc) }, ip });
    assert.equal(res.status, 200, `configuration de ${username}`);
    acc.recovery = res.data.recoveryCodes;
    return { cookie: res.cookie, acc, data: res.data };
  }

  /** Connexion avec mot de passe puis code (TOTP calculé si code non fourni). */
  async function login(username, password, acc, { code, ip } = {}) {
    const first = await call('/auth/login', { body: { username, password }, ip });
    if (first.status !== 200) return first;
    assert.equal(first.data.step, 'totp');
    return call('/auth/login/totp', { body: { challenge: first.data.challenge, code: code ?? await nextCode(acc) }, ip });
  }

  const admin = await setup('admin', 'motdepasse-test');
  return { app, port, base, call, get, setup, login, admin };
}

test('2FA obligatoire : configuration, connexion TOTP, rejeu refusé, codes de secours', async (t) => {
  const s = await startServer(t);
  const { admin } = s;

  // Le mot de passe seul ne crée pas de session
  const first = await s.call('/auth/login', { body: { username: 'admin', password: 'motdepasse-test' } });
  assert.equal(first.status, 200);
  assert.equal(first.cookie, null, 'pas de cookie de session après le mot de passe');
  assert.equal(first.data.step, 'totp', 'admin a configuré sa 2FA au démarrage du test');
  assert.equal(first.data.secret, undefined, 'secret jamais renvoyé une fois la 2FA active');
  assert.equal((await s.call('/auth/me', { method: 'GET' })).status, 401);

  // Configuration (compte neuf créé par l'administrateur : pas de 2FA)
  const created = await s.call('/users', { body: { username: 'frank', password: 'frank-mdp-1', role: 'user' }, cookie: admin.cookie });
  assert.equal(created.status, 201);
  assert.equal(created.data.twoFactor, false);
  const p1 = await s.call('/auth/login', { body: { username: 'Frank', password: 'frank-mdp-1' } });
  assert.equal(p1.data.step, 'setup');
  assert.equal(p1.cookie, null);
  assert.match(p1.data.secret, /^[A-Z2-7]{32}$/);
  assert.equal(p1.data.otpauthUrl, `otpauth://totp/MAirTrack:frank?secret=${p1.data.secret}&issuer=MAirTrack&algorithm=SHA1&digits=6&period=30`);
  const acc = { secret: p1.data.secret, last: -Infinity };
  // Code faux : refusé, pas de session
  const wrong = await s.call('/auth/login/setup', { body: { challenge: p1.data.challenge, code: '000000' === totp(acc.secret) ? '111111' : '000000' } });
  assert.equal(wrong.status, 401);
  assert.equal(wrong.cookie, null);
  // Bon code : 2FA activée, 10 codes de secours, session créée
  const okSetup = await s.call('/auth/login/setup', { body: { challenge: p1.data.challenge, code: await nextCode(acc) } });
  assert.equal(okSetup.status, 200);
  assert.ok(okSetup.cookie);
  assert.equal(okSetup.data.user.username, 'frank');
  assert.equal(okSetup.data.recoveryCodes.length, 10);
  for (const c of okSetup.data.recoveryCodes) assert.match(c, RECOVERY_RE);
  assert.equal(new Set(okSetup.data.recoveryCodes).size, 10);
  const recovery = okSetup.data.recoveryCodes;
  // Le challenge ne sert qu'une fois
  assert.equal((await s.call('/auth/login/setup', { body: { challenge: p1.data.challenge, code: totp(acc.secret) } })).status, 401);
  assert.equal((await s.call('/auth/login/totp', { body: { challenge: 'inexistant', code: '123456' } })).status, 401);

  // Base : secret enregistré, codes de secours hachés ; l'API ne renvoie jamais le secret
  const row = s.app.db.prepare("SELECT * FROM users WHERE username = 'frank'").get();
  assert.equal(row.totp_enabled, 1);
  assert.equal(row.totp_secret, acc.secret);
  const hashes = s.app.db.prepare('SELECT code_hash FROM recovery_codes WHERE user_id = ?').all(row.id).map((r) => r.code_hash);
  assert.equal(hashes.length, 10);
  assert.ok(hashes.every((h) => h.startsWith('sha256$') && !recovery.some((c) => h.includes(c) || h.includes(c.replace('-', '')))));
  const users = await s.get('/users', admin.cookie);
  assert.ok(!users.text.includes(acc.secret), 'secret absent de /api/users');
  const frankRow = users.data.find((u) => u.username === 'frank');
  assert.equal(frankRow.twoFactor, true);
  assert.equal(frankRow.recoveryCodesLeft, 10);
  assert.ok(!(await s.get('/auth/2fa', okSetup.cookie)).text.includes(acc.secret));

  // Connexion suivante : code TOTP ; le code déjà utilisé (même pas de temps) est refusé
  const usedCode = totp(acc.secret, { step: acc.last });
  const replay = await s.login('frank', 'frank-mdp-1', acc, { code: usedCode });
  assert.equal(replay.status, 401, 'rejeu du code de configuration refusé');
  const ok = await s.login('frank', 'frank-mdp-1', acc);
  assert.equal(ok.status, 200);
  assert.ok(ok.cookie);
  assert.equal(ok.data.user.username, 'frank');
  assert.equal(ok.data.recoveryCodeUsed, undefined);
  const again = await s.login('frank', 'frank-mdp-1', acc, { code: totp(acc.secret, { step: acc.last }) });
  assert.equal(again.status, 401, 'rejeu du dernier code refusé');
  assert.equal((await s.get('/auth/me', ok.cookie)).data.user.username, 'frank');

  // Code de secours : accepté une seule fois, saisie tolérante (majuscules, sans tiret)
  const r1 = await s.login('frank', 'frank-mdp-1', acc, { code: recovery[0] });
  assert.equal(r1.status, 200);
  assert.equal(r1.data.recoveryCodeUsed, true);
  assert.equal(r1.data.recoveryCodesLeft, 9);
  assert.equal((await s.login('frank', 'frank-mdp-1', acc, { code: recovery[0] })).status, 401, 'code de secours à usage unique');
  const r2 = await s.login('frank', 'frank-mdp-1', acc, { code: recovery[1].toUpperCase().replace('-', '') });
  assert.equal(r2.status, 200);
  assert.equal(r2.data.recoveryCodesLeft, 8);
  assert.deepEqual((await s.get('/auth/2fa', r2.cookie)).data, { enabled: true, recoveryCodesLeft: 8 });

  // Paramètres : nouveaux codes de secours (code TOTP actuel exigé ; code de secours refusé ici)
  const cookie = r2.cookie;
  assert.equal((await s.call('/auth/2fa/recovery-codes', { body: { code: '12345' }, cookie })).status, 400);
  assert.equal((await s.call('/auth/2fa/recovery-codes', { body: { code: recovery[2] }, cookie })).status, 400);
  const regen = await s.call('/auth/2fa/recovery-codes', { body: { code: await nextCode(acc) }, cookie });
  assert.equal(regen.status, 200);
  assert.equal(regen.data.recoveryCodes.length, 10);
  assert.equal((await s.login('frank', 'frank-mdp-1', acc, { code: recovery[3] })).status, 401, 'anciens codes invalidés');
  assert.equal((await s.get('/auth/2fa', cookie)).data.recoveryCodesLeft, 10);

  // Changer d'authentificateur : mot de passe + code actuel (ici un code de secours), puis code du nouveau
  assert.equal((await s.call('/auth/2fa/reconfigure', { body: { password: 'faux-mdp', code: regen.data.recoveryCodes[0] }, cookie })).status, 400);
  const rec = await s.call('/auth/2fa/reconfigure', { body: { password: 'frank-mdp-1', code: regen.data.recoveryCodes[0] }, cookie });
  assert.equal(rec.status, 200);
  assert.notEqual(rec.data.secret, acc.secret);
  assert.match(rec.data.otpauthUrl, /^otpauth:\/\/totp\/MAirTrack:frank\?/);
  const acc2 = { secret: rec.data.secret, last: -Infinity };
  assert.equal((await s.call('/auth/2fa/reconfigure/confirm', { body: { challenge: rec.data.challenge, code: totp(acc.secret, { step: timeStep() + 5 }) }, cookie })).status, 400);
  const conf = await s.call('/auth/2fa/reconfigure/confirm', { body: { challenge: rec.data.challenge, code: await nextCode(acc2) }, cookie });
  assert.equal(conf.status, 200);
  assert.equal(conf.data.recoveryCodes.length, 10);
  assert.equal(s.app.db.prepare("SELECT totp_secret FROM users WHERE username = 'frank'").get().totp_secret, acc2.secret);
  assert.equal((await s.login('frank', 'frank-mdp-1', acc2)).status, 200, 'connexion avec le nouvel authentificateur');
});

test('administrateur : réinitialisation de la 2FA, session antérieure à la 2FA refusée', async (t) => {
  const s = await startServer(t);
  const { admin } = s;
  const bobId = (await s.call('/users', { body: { username: 'bob', password: 'bob-mdp-123', role: 'user' }, cookie: admin.cookie })).data.id;
  const bob = await s.setup('bob', 'bob-mdp-123');
  assert.equal((await s.get('/auth/me', bob.cookie)).status, 200);
  assert.equal((await s.get('/users', admin.cookie)).data.find((u) => u.id === bobId).twoFactor, true);

  // Réservé à l'administrateur
  assert.equal((await s.call(`/users/${bobId}/reset-2fa`, { cookie: bob.cookie })).status, 403);
  const reset = await s.call(`/users/${bobId}/reset-2fa`, { cookie: admin.cookie });
  assert.equal(reset.status, 200);
  assert.equal(reset.data.twoFactor, false);
  assert.equal(reset.data.recoveryCodesLeft, 0);
  assert.equal((await s.get('/auth/me', bob.cookie)).status, 401, 'sessions supprimées');
  assert.equal(s.app.db.prepare('SELECT COUNT(*) AS n FROM recovery_codes WHERE user_id = ?').get(bobId).n, 0);
  const again = await s.call('/auth/login', { body: { username: 'bob', password: 'bob-mdp-123' } });
  assert.equal(again.data.step, 'setup', 'reconfiguration imposée à la prochaine connexion');
  assert.notEqual(again.data.secret, bob.acc.secret);

  // Session ouverte avant la mise en place de la 2FA (mise à jour) : refusée par l'API
  const gina = (await s.call('/users', { body: { username: 'gina', password: 'gina-mdp-123', role: 'user' }, cookie: admin.cookie })).data;
  const { token } = s.app.auth.createSession(s.app.db.prepare('SELECT * FROM users WHERE id = ?').get(gina.id));
  const me = await s.get('/auth/me', `tl_session=${token}`);
  assert.equal(me.status, 403);
  assert.equal(me.data.twoFactorRequired, true);
  // La déconnexion reste possible
  assert.equal((await s.call('/auth/logout', { cookie: `tl_session=${token}` })).status, 200);
});

test('limite des essais : blocage après 5 échecs, 429, déblocage, journal des connexions', async (t) => {
  const s = await startServer(t);
  const { admin } = s;
  const mk = (username, password) => s.call('/users', { body: { username, password, role: 'user' }, cookie: admin.cookie });
  const bobId = (await mk('bob', 'bob-mdp-123')).data.id;
  const daveId = (await mk('dave', 'dave-mdp-123')).data.id;
  await mk('erin', 'erin-mdp-123');
  const dave = await s.setup('dave', 'dave-mdp-123', '198.51.100.40');
  const bad = (username, ip, password = 'mauvais-mdp-secret') => s.call('/auth/login', { body: { username, password }, ip });

  // Compte inexistant : 4 échecs = 401, le 5e bloque (429) ; même réponse qu'un compte existant
  for (let i = 0; i < 4; i++) assert.equal((await bad('carol', '203.0.113.10')).status, 401);
  const lockedCarol = await bad('carol', '203.0.113.10');
  assert.equal(lockedCarol.status, 429);
  assert.equal(lockedCarol.data.error, 'Trop de tentatives, réessayez dans 15 min');
  assert.equal(lockedCarol.headers.get('retry-after'), String(15 * 60));

  // Compte existant : bloqué par compte (autre adresse) et l'adresse bloquée (autre compte)
  for (let i = 0; i < 4; i++) assert.equal((await bad('bob', '203.0.113.20')).status, 401);
  const lockedBob = await bad('bob', '203.0.113.20');
  assert.equal(lockedBob.status, 429);
  assert.deepEqual(lockedBob.data, lockedCarol.data, 'réponse identique : l\'existence du compte n\'est pas révélée');
  const goodButLocked = await s.call('/auth/login', { body: { username: 'BOB', password: 'bob-mdp-123' }, ip: '203.0.113.21' });
  assert.equal(goodButLocked.status, 429, 'compte bloqué même avec le bon mot de passe, depuis une autre adresse');
  assert.equal(goodButLocked.data.step, undefined);
  assert.equal((await bad('zed', '203.0.113.20')).status, 429, 'adresse bloquée pour tout identifiant');
  assert.equal((await s.call('/auth/login', { body: { username: 'erin', password: 'erin-mdp-123' }, ip: '203.0.113.22' })).status, 200, 'autres comptes et adresses non affectés');

  // Échecs de mot de passe et de code cumulés : 2 + 3 = blocage
  for (let i = 0; i < 2; i++) assert.equal((await bad('dave', '198.51.100.41')).status, 401);
  const p = await s.call('/auth/login', { body: { username: 'dave', password: 'dave-mdp-123' }, ip: '198.51.100.41' });
  assert.equal(p.data.step, 'totp');
  const wrongCode = totp(dave.acc.secret, { step: timeStep() + 10 });
  assert.equal((await s.call('/auth/login/totp', { body: { challenge: p.data.challenge, code: wrongCode }, ip: '198.51.100.41' })).status, 401);
  assert.equal((await s.call('/auth/login/totp', { body: { challenge: p.data.challenge, code: 'abcd-efgh' }, ip: '198.51.100.41' })).status, 401);
  const lockedDave = await s.call('/auth/login/totp', { body: { challenge: p.data.challenge, code: wrongCode }, ip: '198.51.100.41' });
  assert.equal(lockedDave.status, 429);
  // Bon code mais compte bloqué
  const p2 = await s.call('/auth/login', { body: { username: 'dave', password: 'dave-mdp-123' }, ip: '198.51.100.42' });
  assert.equal(p2.status, 429);

  // Un succès remet le compteur à zéro
  for (let i = 0; i < 4; i++) assert.equal((await bad('erin', '192.0.2.50')).status, 401);
  const erin = await s.setup('erin', 'erin-mdp-123', '192.0.2.50');
  assert.ok(erin.cookie);
  for (let i = 0; i < 4; i++) assert.equal((await bad('erin', '192.0.2.50')).status, 401, 'compteur remis à zéro par le succès');
  assert.equal((await bad('erin', '192.0.2.50')).status, 429);

  // Journal : login_failed / login_locked (transport web, identifiant et adresse réelle), sans mot de passe ni code
  const log = await s.get('/connection-failures?hours=0&transport=web', admin.cookie);
  assert.equal(log.status, 200);
  assert.ok(!log.text.includes('mauvais-mdp-secret') && !log.text.includes('bob-mdp-123') && !log.text.includes(wrongCode)
    && !log.text.includes('abcd-efgh'), 'ni mot de passe ni code dans le journal');
  const find = (kind, username, address) => log.data.items.find((f) => f.kind === kind && f.username === username && f.address === address);
  const carolFailed = find('login_failed', 'carol', '203.0.113.10');
  assert.ok(carolFailed);
  assert.equal(carolFailed.transport, 'web');
  assert.equal(carolFailed.imei, null);
  assert.equal(carolFailed.attempts, 5);
  assert.equal(carolFailed.label, 'Échec de connexion web');
  const bobLocked = find('login_locked', 'bob', '203.0.113.20');
  assert.ok(bobLocked);
  assert.match(bobLocked.message, /bloqu/);
  assert.ok(bobLocked.lockedUntil > Date.now() + 14 * 60 * 1000);
  assert.ok(find('login_locked', 'bob', '203.0.113.21'), 'tentative pendant le blocage journalisée');
  assert.ok(find('login_failed', 'dave', '198.51.100.41').message.includes('code'));
  assert.ok(log.data.summary.some((x) => x.kind === 'login_locked'));
  assert.ok(log.data.kinds.some((k) => k.id === 'login_failed') && log.data.kinds.some((k) => k.id === 'login_locked'));
  assert.equal((await s.get('/connection-failures?kind=login_locked', admin.cookie)).data.items.every((f) => f.kind === 'login_locked'), true);

  // Page Utilisateurs : compte bloqué signalé
  let users = (await s.get('/users', admin.cookie)).data;
  assert.ok(users.find((u) => u.id === bobId).lockedUntil > Date.now());
  assert.equal(users.find((u) => u.username === 'admin').lockedUntil, null);

  // Visible avec la permission « connexions », mais déblocage réservé à l'administrateur
  const viewerId = (await s.call('/users', { body: { username: 'veille', password: 'veille-mdp-1', role: 'user', permissions: { view_failures: true } }, cookie: admin.cookie })).data.id;
  assert.ok(viewerId);
  const viewer = await s.setup('veille', 'veille-mdp-1', '192.0.2.60');
  const vlog = await s.get('/connection-failures?hours=0&transport=web', viewer.cookie);
  assert.equal(vlog.status, 200);
  assert.ok(vlog.data.items.some((f) => f.kind === 'login_locked'));
  assert.equal((await s.call(`/connection-failures/${bobLocked.id}/unlock`, { cookie: viewer.cookie })).status, 403);
  assert.equal((await s.call(`/users/${bobId}/unlock`, { cookie: viewer.cookie })).status, 403);
  assert.equal((await s.call(`/connection-failures/${carolFailed.id}/unlock`, { cookie: admin.cookie })).status, 404, 'seulement une ligne de blocage');

  // Déblocage depuis la page Connexions : compte et adresse
  assert.equal((await s.call(`/connection-failures/${bobLocked.id}/unlock`, { cookie: admin.cookie })).status, 200);
  const bobOk = await s.call('/auth/login', { body: { username: 'bob', password: 'bob-mdp-123' }, ip: '203.0.113.21' });
  assert.equal(bobOk.status, 200);
  assert.equal(bobOk.data.step, 'setup');
  assert.equal((await bad('zed', '203.0.113.20')).status, 401, 'adresse débloquée');
  assert.equal((await s.get('/connection-failures?hours=0&kind=login_locked', admin.cookie)).data.items
    .find((f) => f.id === bobLocked.id).lockedUntil, null, 'plus de blocage en cours');

  // Déblocage depuis la page Utilisateurs (compte + adresses bloquées par ses échecs)
  const unlocked = await s.call(`/users/${daveId}/unlock`, { cookie: admin.cookie });
  assert.equal(unlocked.status, 200);
  assert.equal(unlocked.data.lockedUntil, null);
  assert.equal((await s.login('dave', 'dave-mdp-123', dave.acc, { ip: '198.51.100.41' })).status, 200);
  users = (await s.get('/users', admin.cookie)).data;
  assert.equal(users.find((u) => u.id === daveId).lockedUntil, null);
});

test('adresse du client : X-Forwarded-For pris en compte seulement depuis 127.0.0.1 / ::1', async (t) => {
  const s = await startServer(t);
  const trust = s.app.app.get('trust proxy fn');
  assert.equal(trust('127.0.0.1', 0), true);
  assert.equal(trust('::1', 0), true);
  assert.equal(trust('::ffff:127.0.0.1', 0), true);
  assert.equal(trust('203.0.113.5', 0), false);
  assert.equal(trust('192.168.1.10', 0), false);

  // Depuis la boucle locale (reverse proxy) : adresse annoncée ; chaîne : dernière adresse non fiable
  await s.call('/auth/login', { body: { username: 'proxy1', password: 'x' }, ip: '203.0.113.77' });
  await s.call('/auth/login', { body: { username: 'proxy2', password: 'x' }, ip: '198.51.100.1, 203.0.113.78' });
  await s.call('/auth/login', { body: { username: 'direct', password: 'x' } });
  // Depuis une autre interface (client direct) : en-tête ignoré, adresse réelle de la connexion
  const external = Object.values(os.networkInterfaces()).flat().find((i) => i && !i.internal && i.family === 'IPv4');
  if (external) await s.call('/auth/login', { body: { username: 'distant', password: 'x' }, ip: '203.0.113.99', host: external.address });

  const items = (await s.get('/connection-failures?hours=0&kind=login_failed', s.admin.cookie)).data.items;
  const addr = (u) => items.find((f) => f.username === u)?.address;
  assert.equal(addr('proxy1'), '203.0.113.77');
  assert.equal(addr('proxy2'), '203.0.113.78');
  assert.equal(addr('direct'), '127.0.0.1');
  if (external) assert.equal(addr('distant'), external.address, 'X-Forwarded-For falsifié ignoré');
  else t.diagnostic('aucune interface réseau externe : vérification directe non effectuée');
});

test('helper de test : plusieurs connexions du même compte dans la même fenêtre de 30 s', async (t) => {
  const s = await startServer(t);
  const helper = createLoginHelper();
  const req = fetchRequester(s.base);
  await s.call('/users', { body: { username: 'henri', password: 'henri-mdp-1', role: 'user' }, cookie: s.admin.cookie });
  for (let i = 0; i < 4; i++) {
    const r = await helper.login(req, 'henri', 'henri-mdp-1');
    assert.equal(r.status, 200, `connexion n°${i + 1}`);
    assert.ok(r.cookie);
  }
});
