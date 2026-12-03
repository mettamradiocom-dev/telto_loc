'use strict';

const http = require('node:http');
const path = require('node:path');
const express = require('express');
const { WebSocketServer } = require('ws');

const config = require('./config');
const { openDatabase } = require('./db');
const { createAuth, hasPermission } = require('./auth');
const { DeviceManager } = require('./deviceManager');
const { createApi } = require('./api');
const { startTcpServer } = require('./teltonika/tcpServer');
const { startUdpServer } = require('./teltonika/udpServer');
const { startHttpsServer } = require('./tls/httpsServer');
const { createSessionTimeout } = require('./sessionTimeout');

const ts = () => new Date().toISOString();
const log = {
  info: (...a) => console.log(ts(), 'INFO ', ...a),
  warn: (...a) => console.warn(ts(), 'WARN ', ...a),
  error: (...a) => console.error(ts(), 'ERROR', ...a),
};

function start(cfg = config) {
  const db = openDatabase(cfg.dbPath);
  const auth = createAuth(db, cfg);
  const admin = auth.ensureAdmin();
  if (!admin && cfg.adminPassword) {
    log.info('ADMIN_PASSWORD est ignoré : les comptes existent déjà (utilisé seulement au premier démarrage).');
    log.info('Pour réinitialiser un mot de passe : npm run reset-password  (ou reinitialiser-mot-de-passe.cmd)');
  }
  if (admin) {
    log.info('================================================================');
    log.info(` Compte administrateur créé : ${admin.username}`);
    if (admin.generated) log.info(` Mot de passe généré : ${admin.password}  (à changer après connexion)`);
    log.info('================================================================');
  }

  const manager = new DeviceManager(db, cfg, log);

  /* ---------------- HTTP ---------------- */
  const app = express();
  app.disable('x-powered-by');
  // Derrière un reverse proxy local (Caddy…), req.ip = adresse réelle du client (X-Forwarded-For).
  // L'en-tête n'est pris en compte que s'il vient de 127.0.0.1 / ::1 : un client direct ne peut pas
  // falsifier son adresse (limite des essais de connexion, journal des connexions).
  app.set('trust proxy', 'loopback');
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    // Le Referer (origine seule) est exigé par la politique d'usage des tuiles OpenStreetMap
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });
  app.use('/api', createApi({ db, auth, manager, config: cfg }));
  app.use('/vendor/leaflet', express.static(path.dirname(require.resolve('leaflet/dist/leaflet.js'))));
  app.use(express.static(path.join(__dirname, '..', 'public'), { index: 'index.html' }));

  const server = http.createServer(app);
  // HTTPS en parallèle (même application, même WebSocket) ; null si désactivé ou en erreur
  const httpsCtl = startHttpsServer(app, cfg, log);

  /* ---------------- WebSocket temps réel ---------------- */
  // Chaque client ne reçoit que ce que ses droits lui permettent de voir. Les droits sont
  // mis en cache sur la connexion et relus à chaque modification (auth.changed()) et chaque minute.
  // Même gestionnaire pour ws:// (HTTP) et wss:// (HTTPS).
  const wss = new WebSocketServer({ noServer: true });
  // Déconnexion automatique : fermeture du dernier onglet et inactivité (src/sessionTimeout.js)
  const sessionTimeout = createSessionTimeout({ db, cfg, log });
  const onUpgrade = (req, socket, head) => {
    if (!req.url.startsWith('/ws')) return socket.destroy();
    const token = auth.tokenFromRequest(req);
    const user = auth.userFromToken(token);
    // Session ouverte avant l'activation obligatoire de la 2FA : refusée tant que la 2FA n'est pas configurée
    const twoFactorOk = user && db.prepare('SELECT totp_enabled FROM users WHERE id = ?').get(user.id)?.totp_enabled === 1;
    if (!twoFactorOk) {
      socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
      return socket.destroy();
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      ws.token = token;
      ws.user = user;
      ws.access = auth.deviceAccess(user);
      ws.isAlive = true;
      ws.on('pong', () => { ws.isAlive = true; });
      sessionTimeout.attach(ws);
      wss.emit('connection', ws, req);
    });
  };
  server.on('upgrade', onUpgrade);
  if (httpsCtl) httpsCtl.server.on('upgrade', onUpgrade);

  const accessKey = (user, access) => JSON.stringify([user.role, user.permissions,
    access.all ? 'all' : [...access.ids].sort((a, b) => a - b)]);
  const send = (ws, msg) => { if (ws.readyState === 1) ws.send(typeof msg === 'string' ? msg : JSON.stringify(msg)); };
  const visibleDevices = (ws, all = manager.getAll()) => all.filter((d) => auth.canAccess(ws.access, d.id));

  /**
   * Relit la session et les droits d'un client. Session supprimée ou expirée (utilisateur supprimé,
   * mot de passe changé, déconnexion) : la connexion est fermée. Droits modifiés : le client reçoit
   * son nouveau profil et la liste de trackers qu'il voit désormais.
   */
  const refreshClient = (ws, all) => {
    if (ws.readyState !== 1) return false;
    const user = auth.userFromToken(ws.token);
    if (!user) {
      ws.close(4001, 'Session expirée');
      return false;
    }
    const access = auth.deviceAccess(user);
    const before = accessKey(ws.user, ws.access);
    ws.user = user;
    ws.access = access;
    if (accessKey(user, access) === before) return false;
    send(ws, { type: 'me', user });
    send(ws, { type: 'snapshot', devices: visibleDevices(ws, all()) });
    return true;
  };
  const refreshAllClients = () => {
    let cache = null;
    const all = () => (cache ||= manager.getAll());
    for (const ws of wss.clients) refreshClient(ws, all);
  };
  auth.onChange(refreshAllClients);

  const broadcast = (msg, allowed) => {
    const data = JSON.stringify(msg);
    for (const ws of wss.clients) {
      if (ws.readyState === 1 && allowed(ws)) ws.send(data);
    }
  };
  const seesDevice = (id) => (ws) => auth.canAccess(ws.access, id);
  manager.on('device', (e) => broadcast({ type: 'device', ...e }, seesDevice(e.device.id)));
  // Émis juste après la suppression, avant le rafraîchissement des droits : seuls ceux qui le voyaient le reçoivent
  manager.on('deviceDeleted', (e) => broadcast({ type: 'deviceDeleted', ...e }, seesDevice(e.id)));
  manager.on('command', (c) => broadcast({ type: 'command', command: c }, seesDevice(c.deviceId)));
  manager.on('failure', (f) => {
    // IMEI d'un tracker enregistré : réservé à ceux qui voient ce tracker ; IMEI inconnu : visible
    const device = f.imei ? db.prepare('SELECT id FROM devices WHERE imei = ?').get(f.imei) : null;
    broadcast({ type: 'failure', failure: f },
      (ws) => hasPermission(ws.user, 'view_failures') && (!device || auth.canAccess(ws.access, device.id)));
  });

  const heartbeat = setInterval(() => {
    for (const ws of wss.clients) {
      if (!ws.isAlive) { ws.terminate(); continue; }
      ws.isAlive = false;
      ws.ping();
    }
  }, 30000);
  heartbeat.unref();

  // Statut en ligne / hors ligne recalculé périodiquement ; droits et sessions revérifiés
  // (expiration, modification par un autre processus comme scripts/reset-password.js)
  const statusTimer = setInterval(() => {
    const all = manager.getAll();
    for (const ws of wss.clients) {
      if (!refreshClient(ws, () => all) && ws.readyState === 1) send(ws, { type: 'snapshot', devices: visibleDevices(ws, all) });
    }
  }, 60000);
  statusTimer.unref();

  const purgeFailures = () => manager.purgeOldFailures();
  purgeFailures();
  setInterval(purgeFailures, 6 * 3600 * 1000).unref();

  if (cfg.retentionDays) {
    const purge = () => {
      const n = manager.purgeOldPositions();
      if (n) log.info(`Purge : ${n} position(s) de plus de ${cfg.retentionDays} jours supprimée(s)`);
    };
    purge();
    setInterval(purge, 6 * 3600 * 1000).unref();
  }

  server.listen(cfg.httpPort, cfg.httpHost, () => log.info(`[http] Interface web sur http://${cfg.httpHost}:${cfg.httpPort}`));

  /* ---------------- Récepteurs Teltonika ---------------- */
  const tcp = cfg.tcpEnabled ? startTcpServer(manager, { host: cfg.trackerHost, port: cfg.tcpPort }, log) : null;
  const udp = cfg.udpEnabled ? startUdpServer(manager, { host: cfg.trackerHost, port: cfg.udpPort }, log) : null;

  const stop = () => {
    sessionTimeout.stop();
    manager.close();
    for (const ws of wss.clients) ws.terminate();
    server.close();
    if (httpsCtl) httpsCtl.close();
    if (tcp) tcp.closeAll();
    if (udp) udp.close();
    db.close();
  };

  return { app, server, https: httpsCtl ? httpsCtl.server : null, httpsControl: httpsCtl, db, auth, manager, sessionTimeout, tcp, udp, stop };
}

if (require.main === module) {
  const instance = start();
  const shutdown = () => {
    log.info('Arrêt du serveur…');
    instance.stop();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

module.exports = { start };
