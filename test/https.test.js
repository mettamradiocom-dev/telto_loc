'use strict';

/**
 * HTTPS en parallèle du HTTP : certificat auto-signé généré en JavaScript, certificat fourni,
 * rechargement, cookie Secure, WebSocket wss://, fichiers invalides sans arrêt du serveur.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const https = require('node:https');
const tls = require('node:tls');
const crypto = require('node:crypto');
const { once } = require('node:events');
const WebSocket = require('ws');
const { start } = require('../src/index');
const { generateSelfSigned, defaultNames } = require('../src/tls/selfSigned');
const { ensureSelfSigned } = require('../src/tls/httpsServer');
const { createLoginHelper, fetchRequester } = require('./helpers/login');

const cfg = {
  ...require('../src/config'),
  httpHost: '127.0.0.1', httpPort: 0, httpsEnabled: true, httpsHost: '127.0.0.1', httpsPort: 0,
  httpsCert: '', httpsKey: '', publicHost: '',
  trackerHost: '127.0.0.1', tcpEnabled: false, udpEnabled: false,
  dbPath: ':memory:', adminUsername: 'admin', adminPassword: 'motdepasse-test',
};
const quiet = { info() {}, warn() {}, error() {} };
const realConsole = { log: console.log, warn: console.warn, error: console.error };
const tmpDir = (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-https-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
};

/** Démarre le serveur en silence ; renvoie l'instance et les lignes ERROR journalisées. */
async function startQuiet(t, overrides = {}) {
  const errors = [];
  console.log = () => {}; console.warn = () => {};
  console.error = (...a) => errors.push(a.join(' '));
  const app = start({ ...cfg, ...overrides });
  t.after(() => { app.stop(); Object.assign(console, realConsole); });
  app.manager.log = quiet;
  const servers = [app.server, app.https].filter(Boolean);
  await Promise.all(servers.map((s) => (s.listening ? null : once(s, 'listening'))));
  return { app, errors };
}

/** Requête HTTPS en faisant confiance au seul certificat donné. */
function httpsRequest(port, { method = 'GET', urlPath = '/', body, headers = {}, ca }) {
  return new Promise((resolve, reject) => {
    const req = https.request({
      host: '127.0.0.1', port, method, path: urlPath, ca, servername: 'localhost', agent: false,
      headers: { 'Content-Type': 'application/json', Connection: 'close', ...headers },
    }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: data, cert: res.socket.getPeerCertificate?.() }));
    });
    req.on('error', reject);
    req.end(body);
  });
}

/** Empreinte SHA-256 du certificat présenté par le serveur (poignée de main TLS réelle). */
function servedFingerprint(port, ca) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host: '127.0.0.1', port, ca, servername: 'localhost' }, () => {
      const fp = socket.getPeerCertificate().fingerprint256;
      socket.end();
      resolve(fp);
    });
    socket.on('error', reject);
  });
}

/** Requêteur HTTPS pour le helper de connexion (mot de passe puis 2FA). */
const httpsRequester = (port, ca) => async (urlPath, body) => {
  const r = await httpsRequest(port, { method: 'POST', urlPath: `/api${urlPath}`, body: JSON.stringify(body), ca });
  return { status: r.status, setCookie: r.headers['set-cookie'] || [], data: JSON.parse(r.body) };
};

test('certificat auto-signé : X.509 v3 valide, SAN, dates, extensions', () => {
  const names = defaultNames('gps.exemple.fr', 'Mon-PC');
  const { cert, key, x509 } = generateSelfSigned({ names, commonName: 'gps.exemple.fr' });
  assert.match(cert, /^-----BEGIN CERTIFICATE-----/);
  assert.ok(x509.verify(crypto.createPublicKey(key)), 'signature vérifiable avec la clé publique');
  assert.ok(x509.checkPrivateKey(crypto.createPrivateKey(key)));
  assert.equal(x509.ca, false);
  assert.deepEqual(x509.keyUsage, ['1.3.6.1.5.5.7.3.1']); // extendedKeyUsage serverAuth
  for (const host of ['localhost', 'gps.exemple.fr', 'mon-pc']) assert.equal(x509.checkHost(host, { subject: 'never' }), host);
  assert.equal(x509.checkIP('127.0.0.1'), '127.0.0.1');
  assert.equal(x509.checkIP('::1'), '::1');
  assert.equal(x509.checkHost('autre.exemple.fr'), undefined);
  assert.match(x509.subject, /CN=gps\.exemple\.fr/);

  const from = new Date(x509.validFrom).getTime();
  const to = new Date(x509.validTo).getTime();
  assert.ok(from <= Date.now() && from > Date.now() - 2 * 3600e3);
  assert.ok(Math.abs((to - Date.now()) / 86400e3 - 825) < 1, 'validité d\'environ 825 jours');

  // PUBLIC_HOST sous forme d'adresse IP : entrée iPAddress
  const ip = generateSelfSigned({ names: defaultNames('203.0.113.7') }).x509;
  assert.equal(ip.checkIP('203.0.113.7'), '203.0.113.7');
  assert.match(ip.subjectAltName, /IP Address:203\.0\.113\.7/);
});

test('certificat auto-signé sur disque : création, réutilisation, regénération', (t) => {
  const dir = tmpDir(t);
  const c = { dbPath: path.join(dir, 'base.db'), publicHost: 'gps.exemple.fr' };
  const logs = [];
  const log = { info: (m) => logs.push(m), warn() {}, error() {} };

  const first = ensureSelfSigned(c, log);
  assert.equal(first.generated, true);
  assert.equal(first.certPath, path.join(dir, 'certs', 'selfsigned-cert.pem'));
  assert.equal(first.keyPath, path.join(dir, 'certs', 'selfsigned-key.pem'));
  if (process.platform !== 'win32') assert.equal(fs.statSync(first.keyPath).mode & 0o777, 0o600);

  const again = ensureSelfSigned(c, log);
  assert.equal(again.generated, false, 'réutilisé au démarrage suivant');
  assert.equal(again.x509.fingerprint256, first.x509.fingerprint256);

  // PUBLIC_HOST modifié : le certificat ne le couvre plus, il est regénéré
  const moved = ensureSelfSigned({ ...c, publicHost: '198.51.100.20' }, log);
  assert.equal(moved.generated, true);
  assert.equal(moved.x509.checkIP('198.51.100.20'), '198.51.100.20');
  assert.ok(logs.some((m) => /non couvert/.test(m)));

  // Certificat proche de l'expiration (< 30 jours) : regénéré
  const short = generateSelfSigned({ names: defaultNames('198.51.100.20'), days: 10 });
  fs.writeFileSync(moved.certPath, short.cert);
  fs.writeFileSync(moved.keyPath, short.key);
  const renewed = ensureSelfSigned({ ...c, publicHost: '198.51.100.20' }, log);
  assert.equal(renewed.generated, true);
  assert.ok(new Date(renewed.x509.validTo) - Date.now() > 800 * 86400e3);
});

test('HTTPS + HTTP en parallèle : login, cookie Secure, WebSocket wss://', async (t) => {
  const { app } = await startQuiet(t);
  assert.ok(app.https, 'serveur HTTPS démarré');
  const httpsPort = app.https.address().port;
  const httpPort = app.server.address().port;
  const info = app.httpsControl.info;
  assert.equal(info.selfSigned, true);
  assert.equal(info.certPath, null, 'base en mémoire : certificat en mémoire seulement');
  const ca = info.cert;

  // Poignée de main TLS réelle : le certificat présenté est celui annoncé, et validé par le client
  assert.equal(await servedFingerprint(httpsPort, ca), info.fingerprint256);
  // Sans lui faire confiance, le client refuse (auto-signé)
  await assert.rejects(servedFingerprint(httpsPort, undefined), /self.signed|unable to verify/i);

  // Page et API servies en HTTPS, sans en-tête HSTS (le HTTP reste utilisé)
  const page = await httpsRequest(httpsPort, { ca });
  assert.equal(page.status, 200);
  assert.match(page.body, /<html/i);
  assert.equal(page.headers['strict-transport-security'], undefined);
  assert.equal((await httpsRequest(httpsPort, { urlPath: '/api/devices', ca })).status, 401);

  // Login HTTPS (mot de passe puis 2FA) : cookie Secure, posé seulement après le second facteur
  const logins = createLoginHelper();
  const res = await logins.login(httpsRequester(httpsPort, ca), 'admin', 'motdepasse-test');
  assert.equal(res.first.step, 'setup');
  assert.equal(res.status, 200);
  const setCookie = res.setCookie[0];
  assert.match(setCookie, /^__Host-tl_session=/);
  assert.match(setCookie, /; Secure/);
  assert.match(setCookie, /HttpOnly/);
  const secureCookie = setCookie.split(';')[0];
  const me = await httpsRequest(httpsPort, { urlPath: '/api/auth/me', headers: { Cookie: secureCookie }, ca });
  assert.equal(me.status, 200);
  assert.equal(JSON.parse(me.body).user.username, 'admin');

  // Login HTTP : pas de Secure (sinon le navigateur ne le renverrait pas en HTTP)
  const r2 = await logins.login(fetchRequester(`http://127.0.0.1:${httpPort}/api`), 'admin', 'motdepasse-test');
  assert.equal(r2.first.step, 'totp');
  assert.equal(r2.status, 200);
  const httpSetCookie = r2.setCookie[0];
  assert.match(httpSetCookie, /^tl_session=/);
  assert.doesNotMatch(httpSetCookie, /Secure/);
  // Le cookie Secure n'est pas reconnu en HTTP (le navigateur ne l'y enverrait d'ailleurs pas)
  const viaHttp = await fetch(`http://127.0.0.1:${httpPort}/api/auth/me`, { headers: { Cookie: secureCookie } });
  assert.equal(viaHttp.status, 401);

  // WebSocket wss:// authentifié par le cookie HTTPS
  const ws = new WebSocket(`wss://127.0.0.1:${httpsPort}/ws`, { ca, servername: 'localhost', headers: { Cookie: secureCookie } });
  t.after(() => ws.terminate());
  await once(ws, 'open');
  const msg = once(ws, 'message');
  app.manager.emit('device', { device: { id: 1 } }); // diffusion vers les clients autorisés
  assert.equal(JSON.parse((await msg)[0]).type, 'device');

  // wss:// sans session : refusé
  const anon = new WebSocket(`wss://127.0.0.1:${httpsPort}/ws`, { ca, servername: 'localhost' });
  const [err] = await once(anon, 'error');
  assert.match(err.message, /401/);

  // Déconnexion en HTTPS : les deux cookies sont effacés
  const out = await httpsRequest(httpsPort, { method: 'POST', urlPath: '/api/auth/logout', headers: { Cookie: secureCookie }, ca });
  assert.equal(out.status, 200);
  assert.ok(out.headers['set-cookie'].some((c) => /^__Host-tl_session=;.*Max-Age=0.*Secure/.test(c)));
});

test('certificat fourni (HTTPS_CERT / HTTPS_KEY) et rechargement sans redémarrage', async (t) => {
  const dir = tmpDir(t);
  const certFile = path.join(dir, 'fullchain.pem');
  const keyFile = path.join(dir, 'privkey.pem');
  const names = [{ type: 'dns', value: 'localhost' }, { type: 'ip', value: '127.0.0.1' }];
  const one = generateSelfSigned({ names, days: 90 });
  fs.writeFileSync(certFile, one.cert);
  fs.writeFileSync(keyFile, one.key);

  const { app, errors } = await startQuiet(t, { httpsCert: certFile, httpsKey: keyFile });
  const port = app.https.address().port;
  assert.equal(app.httpsControl.info.selfSigned, false);
  assert.equal(await servedFingerprint(port, one.cert), one.x509.fingerprint256);

  // Renouvellement (ex. Let's Encrypt) : nouveaux fichiers rechargés à chaud
  const two = generateSelfSigned({ names, days: 90 });
  fs.writeFileSync(certFile, two.cert);
  fs.writeFileSync(keyFile, two.key);
  assert.equal(app.httpsControl.reload(), true);
  assert.equal(await servedFingerprint(port, two.cert), two.x509.fingerprint256);
  assert.equal(app.httpsControl.reload(), false, 'pas de changement : rien à recharger');

  // Fichier corrompu pendant le fonctionnement : l'ancien certificat reste en service
  fs.writeFileSync(certFile, 'pas un certificat');
  assert.equal(app.httpsControl.reload(), false);
  assert.ok(errors.some((e) => /ancien reste en service/.test(e)));
  assert.equal(await servedFingerprint(port, two.cert), two.x509.fingerprint256);
});

test('fichiers invalides : HTTPS désactivé, HTTP toujours disponible', async (t) => {
  const dir = tmpDir(t);
  const bad = path.join(dir, 'invalide.pem');
  fs.writeFileSync(bad, 'ceci n\'est pas un PEM');
  const a = generateSelfSigned({ names: defaultNames('') });
  const b = generateSelfSigned({ names: defaultNames('') });
  const certA = path.join(dir, 'a-cert.pem');
  const keyB = path.join(dir, 'b-key.pem');
  fs.writeFileSync(certA, a.cert);
  fs.writeFileSync(keyB, b.key);

  const cases = [
    [{ httpsCert: path.join(dir, 'absent.pem'), httpsKey: path.join(dir, 'absent-key.pem') }, /introuvable/],
    [{ httpsCert: bad, httpsKey: keyB }, /HTTPS_CERT invalide/],
    [{ httpsCert: certA, httpsKey: bad }, /HTTPS_KEY invalide/],
    [{ httpsCert: certA, httpsKey: keyB }, /ne correspond pas/],
    [{ httpsCert: certA, httpsKey: '' }, /ensemble/],
  ];
  for (const [overrides, expected] of cases) {
    const { app, errors } = await startQuiet(t, overrides);
    assert.equal(app.https, null);
    assert.ok(errors.some((e) => expected.test(e)), `message attendu ${expected} dans : ${errors.join(' | ')}`);
    assert.ok(errors.some((e) => /HTTPS désactivé/.test(e)));
    const r = await fetch(`http://127.0.0.1:${app.server.address().port}/api/devices`);
    assert.equal(r.status, 401, 'HTTP fonctionne toujours');
  }

  // HTTPS_ENABLED=false
  const { app } = await startQuiet(t, { httpsEnabled: false });
  assert.equal(app.https, null);
});
