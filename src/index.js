'use strict';

const http = require('node:http');
const path = require('node:path');
const express = require('express');
const { WebSocketServer } = require('ws');

const config = require('./config');
const { openDatabase } = require('./db');
const { createAuth, ROLE_LEVEL } = require('./auth');
const { DeviceManager } = require('./deviceManager');
const { createApi } = require('./api');
const { startTcpServer } = require('./teltonika/tcpServer');
const { startUdpServer } = require('./teltonika/udpServer');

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

  /* ---------------- WebSocket temps réel ---------------- */
  const wss = new WebSocketServer({ noServer: true });
  server.on('upgrade', (req, socket, head) => {
    if (!req.url.startsWith('/ws')) return socket.destroy();
    const user = auth.userFromRequest(req);
    if (!user) {
      socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
      return socket.destroy();
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      ws.user = user;
      ws.isAlive = true;
      ws.on('pong', () => { ws.isAlive = true; });
      wss.emit('connection', ws, req);
    });
  });

  const broadcast = (msg, minRole = 'viewer') => {
    const data = JSON.stringify(msg);
    for (const ws of wss.clients) {
      if (ws.readyState === 1 && ROLE_LEVEL[ws.user.role] >= ROLE_LEVEL[minRole]) ws.send(data);
    }
  };
  manager.on('device', (e) => broadcast({ type: 'device', ...e }));
  manager.on('deviceDeleted', (e) => broadcast({ type: 'deviceDeleted', ...e }));
  manager.on('command', (c) => broadcast({ type: 'command', command: c }));
  manager.on('failure', (f) => broadcast({ type: 'failure', failure: f }, 'operator'));

  const heartbeat = setInterval(() => {
    for (const ws of wss.clients) {
      if (!ws.isAlive) { ws.terminate(); continue; }
      ws.isAlive = false;
      ws.ping();
    }
  }, 30000);
  heartbeat.unref();

  // Statut en ligne / hors ligne recalculé périodiquement
  const statusTimer = setInterval(() => broadcast({ type: 'snapshot', devices: manager.getAll() }), 60000);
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
    manager.close();
    for (const ws of wss.clients) ws.terminate();
    server.close();
    if (tcp) tcp.closeAll();
    if (udp) udp.close();
    db.close();
  };

  return { app, server, db, manager, tcp, udp, stop };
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
