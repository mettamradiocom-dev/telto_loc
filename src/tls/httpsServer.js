'use strict';

/**
 * Serveur HTTPS de l'interface web, en parallèle du HTTP.
 *
 * - Certificat fourni (HTTPS_CERT / HTTPS_KEY, ex. fullchain.pem et privkey.pem de Let's Encrypt) :
 *   vérifié au démarrage, puis relu quand les fichiers changent (fs.watchFile) et toutes les 12 h,
 *   sans redémarrage (server.setSecureContext).
 * - Sinon : certificat auto-signé généré au premier démarrage dans <dossier de la base>/certs,
 *   réutilisé ensuite, regénéré s'il expire sous 30 jours ou ne couvre plus PUBLIC_HOST / le nom
 *   de la machine. Base en mémoire (':memory:') : certificat généré en mémoire uniquement.
 * - Toute erreur (fichiers illisibles, clé ne correspondant pas, port occupé) désactive le HTTPS
 *   avec un message ERROR, sans arrêter le HTTP ni les récepteurs des trackers.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const https = require('node:https');
const tls = require('node:tls');
const crypto = require('node:crypto');
const { generateSelfSigned, defaultNames, parseHostName, certCoversName } = require('./selfSigned');

const SELF_CERT = 'selfsigned-cert.pem';
const SELF_KEY = 'selfsigned-key.pem';
const RENEW_BEFORE_MS = 30 * 86400 * 1000;
const CHECK_INTERVAL_MS = 12 * 3600 * 1000;
const WATCH_INTERVAL_MS = 60 * 1000;

const daysLeft = (x509) => Math.floor((new Date(x509.validTo).getTime() - Date.now()) / 86400000);

/**
 * Lit et vérifie un couple certificat / clé PEM. Lève une Error au message explicite en français.
 * @returns {{ cert: string, key: string, x509: crypto.X509Certificate }}
 */
function loadCertificateFiles(certPath, keyPath) {
  const read = (file, what) => {
    try {
      return fs.readFileSync(file, 'utf8');
    } catch (e) {
      const why = e.code === 'ENOENT' ? 'fichier introuvable'
        : e.code === 'EACCES' || e.code === 'EPERM' ? 'accès refusé (droits de lecture insuffisants)'
          : e.message;
      throw new Error(`${what} illisible (${file}) : ${why}`);
    }
  };
  const cert = read(certPath, 'Certificat HTTPS_CERT');
  const key = read(keyPath, 'Clé privée HTTPS_KEY');

  let x509;
  try {
    x509 = new crypto.X509Certificate(cert);
  } catch (e) {
    throw new Error(`Certificat HTTPS_CERT invalide (${certPath}) : fichier PEM « BEGIN CERTIFICATE » attendu (${e.message})`);
  }
  let keyObject;
  try {
    keyObject = crypto.createPrivateKey(key);
  } catch (e) {
    const why = /passphrase/i.test(e.message) ? 'clé protégée par mot de passe, non prise en charge' : e.message;
    throw new Error(`Clé privée HTTPS_KEY invalide (${keyPath}) : ${why}`);
  }
  if (!x509.checkPrivateKey(keyObject)) {
    throw new Error(`La clé privée (${keyPath}) ne correspond pas au certificat (${certPath})`);
  }
  try {
    tls.createSecureContext({ cert, key });
  } catch (e) {
    throw new Error(`Certificat ou clé refusé par TLS : ${e.message}`);
  }
  return { cert, key, x509 };
}

/** Dossier des certificats auto-signés : « certs » à côté de la base (null pour une base en mémoire). */
const selfSignedDir = (cfg) => (cfg.dbPath === ':memory:' ? null : path.join(path.dirname(cfg.dbPath), 'certs'));

/** Noms dont la disparition du certificat impose une regénération. */
const requiredNames = (cfg) => [parseHostName(cfg.publicHost), parseHostName(os.hostname())].filter(Boolean);

/**
 * Certificat auto-signé : réutilise celui du disque s'il est encore valable, sinon en génère un.
 * @returns {{ cert, key, x509, generated: boolean, certPath, keyPath, reason? }}
 */
function ensureSelfSigned(cfg, log) {
  const dir = selfSignedDir(cfg);
  const names = defaultNames(cfg.publicHost);
  const commonName = parseHostName(cfg.publicHost)?.value;
  if (!dir) return { ...generateSelfSigned({ names, commonName }), generated: true, certPath: null, keyPath: null };

  const certPath = path.join(dir, SELF_CERT);
  const keyPath = path.join(dir, SELF_KEY);
  let reason = 'premier démarrage';
  if (fs.existsSync(certPath) && fs.existsSync(keyPath)) {
    try {
      const existing = loadCertificateFiles(certPath, keyPath);
      const missing = requiredNames(cfg).filter((n) => !certCoversName(existing.x509, n));
      const expiresAt = new Date(existing.x509.validTo).getTime();
      if (expiresAt - Date.now() < RENEW_BEFORE_MS) reason = `expiration le ${existing.x509.validTo}`;
      else if (missing.length) reason = `nom(s) non couvert(s) : ${missing.map((n) => n.value).join(', ')}`;
      else return { ...existing, generated: false, certPath, keyPath };
    } catch (e) {
      reason = `certificat existant inutilisable : ${e.message}`;
    }
  }

  const generated = generateSelfSigned({ names, commonName });
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(keyPath, generated.key, { mode: 0o600 });
  try { fs.chmodSync(keyPath, 0o600); } catch { /* sans effet sous Windows */ }
  fs.writeFileSync(certPath, generated.cert);
  log.info(`[https] Certificat auto-signé généré (${reason}) : ${certPath}`);
  return { ...generated, generated: true, certPath, keyPath, reason };
}

/** Certificat à utiliser selon la configuration (fourni ou auto-signé). */
function resolveCertificate(cfg, log) {
  if (cfg.httpsCert || cfg.httpsKey) {
    if (!cfg.httpsCert || !cfg.httpsKey) {
      throw new Error('HTTPS_CERT et HTTPS_KEY doivent être renseignés ensemble (ou tous deux vides pour un certificat auto-signé)');
    }
    return { ...loadCertificateFiles(cfg.httpsCert, cfg.httpsKey), selfSigned: false, certPath: cfg.httpsCert, keyPath: cfg.httpsKey };
  }
  return { ...ensureSelfSigned(cfg, log), selfSigned: true };
}

/** Description publique du certificat en service. */
const describe = (c) => ({
  selfSigned: c.selfSigned,
  cert: c.cert,
  certPath: c.certPath,
  keyPath: c.keyPath,
  fingerprint256: c.x509.fingerprint256,
  subject: c.x509.subject,
  subjectAltName: c.x509.subjectAltName,
  validFrom: c.x509.validFrom,
  validTo: c.x509.validTo,
});

function logCertificate(c, log, prefix = 'Certificat') {
  const kind = c.selfSigned ? 'auto-signé' : `fourni (${c.certPath})`;
  log.info(`[https] ${prefix} ${kind}, valable jusqu'au ${c.x509.validTo}`);
  log.info(`[https] Empreinte SHA-256 : ${c.x509.fingerprint256}`);
  if (c.selfSigned) {
    log.info(`[https] Noms couverts : ${c.x509.subjectAltName}`);
    log.warn('[https] Certificat auto-signé : le navigateur affichera un avertissement (attendu). '
      + 'Comparer l\'empreinte ci-dessus avant d\'accepter, ou fournir HTTPS_CERT / HTTPS_KEY.');
  } else if (daysLeft(c.x509) < 0) {
    log.error(`[https] Le certificat fourni a expiré le ${c.x509.validTo} : les navigateurs le refuseront`);
  } else if (daysLeft(c.x509) < 15) {
    log.warn(`[https] Le certificat fourni expire dans ${daysLeft(c.x509)} jour(s) (${c.x509.validTo})`);
  }
}

/**
 * Démarre le serveur HTTPS avec l'application Express donnée.
 * @returns {null | { server: https.Server, info: object, reload: () => boolean, close: () => void }}
 */
function startHttpsServer(app, cfg, log) {
  if (!cfg.httpsEnabled) {
    log.info('[https] HTTPS désactivé (HTTPS_ENABLED=false)');
    return null;
  }

  let current;
  try {
    current = resolveCertificate(cfg, log);
  } catch (e) {
    log.error(`[https] ${e.message}`);
    log.error('[https] HTTPS désactivé : l\'interface HTTP et les récepteurs des trackers continuent de fonctionner.');
    return null;
  }

  const server = https.createServer({ cert: current.cert, key: current.key }, app);
  const ctl = { server, info: describe(current), reload, close };
  server.tlsInfo = ctl.info;

  server.on('error', (e) => {
    const why = e.code === 'EADDRINUSE' ? 'port déjà utilisé' : e.code === 'EACCES' ? 'droits insuffisants pour ce port' : e.message;
    log.error(`[https] Impossible d'écouter sur ${cfg.httpsHost}:${cfg.httpsPort} : ${why}`);
    log.error('[https] HTTPS désactivé : l\'interface HTTP et les récepteurs des trackers continuent de fonctionner.');
  });
  // Les erreurs de poignée de main (navigateur qui refuse l'auto-signé, scanner) ne sont pas des incidents
  server.on('tlsClientError', () => {});

  server.listen(cfg.httpsPort, cfg.httpsHost, () => {
    log.info(`[https] Interface web sur https://${cfg.httpsHost}:${server.address().port}`);
    logCertificate(current, log);
  });

  /**
   * Relit le certificat (fourni : fichiers modifiés ; auto-signé : regénération si nécessaire).
   * Garde l'ancien en cas d'erreur. Renvoie true si un nouveau certificat est en service.
   */
  function reload() {
    let next;
    try {
      next = resolveCertificate(cfg, log);
    } catch (e) {
      log.error(`[https] Rechargement du certificat impossible, l'ancien reste en service : ${e.message}`);
      return false;
    }
    if (next.cert === current.cert && next.key === current.key) return false;
    try {
      server.setSecureContext({ cert: next.cert, key: next.key });
    } catch (e) {
      log.error(`[https] Rechargement du certificat impossible, l'ancien reste en service : ${e.message}`);
      return false;
    }
    current = next;
    ctl.info = describe(current);
    server.tlsInfo = ctl.info;
    logCertificate(current, log, 'Nouveau certificat chargé :');
    return true;
  }

  // Renouvellement (Let's Encrypt) : surveillance des fichiers fournis + contrôle toutes les 12 h
  let debounce = null;
  const onFileChange = (curr, prev) => {
    if (curr.mtimeMs === prev.mtimeMs && curr.ino === prev.ino && curr.size === prev.size) return;
    clearTimeout(debounce);
    // Laisse le temps d'écrire le certificat et la clé avant de relire
    debounce = setTimeout(reload, 2000);
    debounce.unref();
  };
  const watched = current.selfSigned ? [] : [cfg.httpsCert, cfg.httpsKey];
  for (const file of watched) fs.watchFile(file, { interval: WATCH_INTERVAL_MS, persistent: false }, onFileChange);
  const periodic = setInterval(reload, CHECK_INTERVAL_MS);
  periodic.unref();

  function close() {
    clearInterval(periodic);
    clearTimeout(debounce);
    for (const file of watched) fs.unwatchFile(file, onFileChange);
    server.close();
    server.closeAllConnections?.();
  }

  return ctl;
}

module.exports = { startHttpsServer, loadCertificateFiles, ensureSelfSigned, resolveCertificate };
