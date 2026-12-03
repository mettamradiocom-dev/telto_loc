'use strict';

const fs = require('node:fs');
const path = require('node:path');

// Charge le fichier .env à la racine du projet (ENV_FILE pour un autre chemin).
// Les variables déjà définies dans l'environnement restent prioritaires.
const envFile = process.env.ENV_FILE || path.join(__dirname, '..', '.env');
if (fs.existsSync(envFile)) process.loadEnvFile(envFile);

const bool = (v, d) => (v === undefined || v === '' ? d : ['1', 'true', 'yes', 'on'].includes(String(v).toLowerCase()));
const int = (v, d) => (v === undefined || v === '' ? d : parseInt(v, 10));
// Délai positif ou 0 (désactivé) ; NaN -> valeur par défaut
const delay = (n, d) => (Number.isNaN(n) ? d : Math.max(0, n));

const root = path.join(__dirname, '..');
// Un chemin relatif est résolu depuis la racine du projet (et non le dossier courant) ; vide = non renseigné
const filePath = (v) => (v ? path.resolve(root, v) : '');
const httpHost = process.env.HTTP_HOST || '0.0.0.0';

module.exports = {
  httpHost,
  httpPort: int(process.env.HTTP_PORT, 8080),

  // HTTPS en parallèle du HTTP (pas de redirection). Sans HTTPS_CERT / HTTPS_KEY, un certificat
  // auto-signé est généré dans data/certs (à côté de la base).
  httpsEnabled: bool(process.env.HTTPS_ENABLED, true),
  httpsHost: process.env.HTTPS_HOST || httpHost,
  httpsPort: int(process.env.HTTPS_PORT, 8443),
  httpsCert: filePath(process.env.HTTPS_CERT),
  httpsKey: filePath(process.env.HTTPS_KEY),

  tcpEnabled: bool(process.env.TCP_ENABLED, true),
  tcpPort: int(process.env.TCP_PORT, 5027),
  udpEnabled: bool(process.env.UDP_ENABLED, true),
  udpPort: int(process.env.UDP_PORT, 5027),
  trackerHost: process.env.TRACKER_HOST || '0.0.0.0',

  // Adresse publique à saisir dans le configurateur Teltonika (affichage seulement)
  publicHost: process.env.PUBLIC_HOST || '',

  dbPath: process.env.DB_PATH === ':memory:'
    ? ':memory:'
    : path.resolve(root, process.env.DB_PATH || path.join('data', 'telto_loc.db')),

  adminUsername: process.env.ADMIN_USERNAME || 'admin',
  adminPassword: process.env.ADMIN_PASSWORD || '',

  // Limite des essais de connexion (mot de passe ou code 2FA), comptés par compte et par adresse IP
  loginMaxAttempts: Math.max(1, int(process.env.LOGIN_MAX_ATTEMPTS, 5) || 5),
  loginLockMinutes: Math.max(1, int(process.env.LOGIN_LOCK_MINUTES, 15) || 15),

  sessionTtlHours: int(process.env.SESSION_TTL_HOURS, 24 * 7),
  secureCookies: bool(process.env.SECURE_COOKIES, false),

  // Déconnexion automatique (src/sessionTimeout.js), 0 = désactivé :
  //  - délai après la fermeture du dernier onglet MAirTrack (ou une coupure réseau, un PC éteint) ;
  //  - durée sans action de l'utilisateur (clic, touche, molette, toucher), page ouverte ou non.
  //  Valeur illisible = valeur par défaut ; les minutes acceptent les décimales (ex. 0.5).
  pageCloseLogoutSeconds: delay(int(process.env.PAGE_CLOSE_LOGOUT_SECONDS, 120), 120),
  idleTimeoutMinutes: delay(Number.parseFloat(process.env.IDLE_TIMEOUT_MINUTES || '30'), 30),

  // Délai sans données après lequel un boîtier est considéré hors ligne (UDP / TCP)
  offlineAfterSeconds: int(process.env.OFFLINE_AFTER_SECONDS, 600),
  tcpIdleTimeoutSeconds: int(process.env.TCP_IDLE_TIMEOUT_SECONDS, 900),
  commandTimeoutSeconds: int(process.env.COMMAND_TIMEOUT_SECONDS, 120),

  // 0 = conservation illimitée de l'historique
  retentionDays: int(process.env.RETENTION_DAYS, 0),
  // Durée de conservation du journal des connexions échouées
  failureRetentionDays: int(process.env.FAILURE_RETENTION_DAYS, 30),
};
