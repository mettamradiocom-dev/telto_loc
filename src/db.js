'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

/**
 * Comptes : rôle « admin » (tous les droits) ou « user » avec des permissions cochables.
 * Les colonnes perm_* valent 0 ou 1 ; elles sont ignorées pour un administrateur.
 */
const PERMISSION_COLUMNS = ['edit_devices', 'send_commands', 'manage_devices', 'view_failures', 'all_devices'];

const USERS_TABLE = (name) => `CREATE TABLE IF NOT EXISTS ${name} (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin', 'user')),
${PERMISSION_COLUMNS.map((p) => `  perm_${p} INTEGER NOT NULL DEFAULT 0 CHECK (perm_${p} IN (0, 1)),`).join('\n')}
  created_at INTEGER NOT NULL,
  last_login INTEGER
);`;

const SCHEMA = `
${USERS_TABLE('users')}

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  imei TEXT NOT NULL UNIQUE,
  model TEXT NOT NULL DEFAULT 'FMM920',
  transport TEXT NOT NULL DEFAULT 'tcp' CHECK (transport IN ('tcp', 'udp')),
  codec TEXT NOT NULL DEFAULT '8E' CHECK (codec IN ('8', '8E', '16')),
  phone TEXT,
  description TEXT,
  color TEXT NOT NULL DEFAULT '#2563eb',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  last_seen INTEGER,
  last_ip TEXT,
  last_transport TEXT,
  last_codec TEXT,
  last_fix_time INTEGER,
  last_lat REAL,
  last_lng REAL,
  last_altitude INTEGER,
  last_angle INTEGER,
  last_satellites INTEGER,
  last_speed INTEGER,
  last_io TEXT
);

CREATE TABLE IF NOT EXISTS positions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  ts INTEGER NOT NULL,
  received_at INTEGER NOT NULL,
  lat REAL NOT NULL,
  lng REAL NOT NULL,
  altitude INTEGER,
  angle INTEGER,
  satellites INTEGER,
  speed INTEGER,
  valid INTEGER NOT NULL,
  priority INTEGER,
  event_io INTEGER,
  generation_type INTEGER,
  codec TEXT,
  transport TEXT,
  io TEXT
);
CREATE INDEX IF NOT EXISTS idx_positions_device_ts ON positions(device_id, ts);

CREATE TABLE IF NOT EXISTS commands (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  command TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'answered', 'timeout', 'cancelled')),
  response TEXT,
  created_at INTEGER NOT NULL,
  sent_at INTEGER,
  answered_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_commands_device ON commands(device_id, id);

CREATE TABLE IF NOT EXISTS connection_failures (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  transport TEXT NOT NULL,
  address TEXT NOT NULL,
  kind TEXT NOT NULL,
  imei TEXT NOT NULL DEFAULT '',
  message TEXT,
  sample TEXT,
  last_port INTEGER,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 1,
  UNIQUE (transport, address, kind, imei)
);
CREATE INDEX IF NOT EXISTS idx_failures_last_seen ON connection_failures(last_seen);

-- Trackers attribués à un utilisateur sans la permission « all_devices »
CREATE TABLE IF NOT EXISTS user_devices (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, device_id)
);
CREATE INDEX IF NOT EXISTS idx_user_devices_device ON user_devices(device_id);
`;

function openDatabase(dbPath) {
  if (dbPath !== ':memory:') fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
  db.exec(SCHEMA);
  migrate(db);
  return db;
}

/** Migrations des bases créées par une version précédente. */
function migrate(db) {
  const hasUnknown = db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'unknown_devices'").get();
  if (hasUnknown) {
    // Ancienne liste des IMEI refusés -> journal des connexions échouées
    db.exec(`
      INSERT OR IGNORE INTO connection_failures
        (transport, address, kind, imei, message, last_port, first_seen, last_seen, attempts)
      SELECT COALESCE(transport, 'tcp'),
        -- "adresse:port" -> "adresse" (on retire les chiffres finaux puis le ':')
        CASE WHEN instr(ip, ':') > 0 THEN rtrim(rtrim(ip, '0123456789'), ':') ELSE COALESCE(ip, '') END,
        CASE WHEN reason = 'IMEI non enregistré' THEN 'unknown_imei'
             WHEN reason = 'Matériel désactivé' THEN 'disabled' ELSE 'transport_mismatch' END,
        imei, reason, NULL, first_seen, last_seen, attempts
      FROM unknown_devices;
      DROP TABLE unknown_devices;
    `);
  }
  migrateUserRoles(db);
  migrateSessionActivity(db);
  migrateTwoFactor(db);
}

/**
 * Déconnexion automatique : colonnes de suivi des sessions.
 *   detached_at      : instant où la dernière page ouverte (WebSocket /ws) s'est fermée ; NULL = au moins
 *                      une page connectée. Renseigné à la création (la page a le délai pour se connecter).
 *   last_activity_at : dernière action de l'utilisateur signalée par une page (clic, touche, molette…).
 * Valeurs initialisées par l'insertion de session (src/auth.js) ; les sessions existantes reçoivent
 * l'instant de la migration.
 */
function migrateSessionActivity(db) {
  const columns = db.prepare('PRAGMA table_info(sessions)').all().map((c) => c.name);
  const now = Date.now();
  if (!columns.includes('detached_at')) {
    db.exec('ALTER TABLE sessions ADD COLUMN detached_at INTEGER');
    db.prepare('UPDATE sessions SET detached_at = ?').run(now);
  }
  if (!columns.includes('last_activity_at')) {
    db.exec('ALTER TABLE sessions ADD COLUMN last_activity_at INTEGER');
    db.prepare('UPDATE sessions SET last_activity_at = ?').run(now);
  }
}

/**
 * Anciens rôles viewer/operator/admin -> admin ou user avec permissions.
 * La contrainte CHECK sur role impose de reconstruire la table users (procédure SQLite :
 * nouvelle table, copie, suppression, renommage), clés étrangères désactivées pendant
 * l'opération pour que la suppression de l'ancienne table ne vide pas sessions/commands.
 *   admin    -> admin
 *   operator -> user, toutes les permissions et accès à tous les trackers
 *   viewer   -> user, lecture seule sur tous les trackers
 */
function migrateUserRoles(db) {
  const columns = db.prepare('PRAGMA table_info(users)').all().map((c) => c.name);
  if (columns.includes('perm_all_devices')) return; // déjà au nouveau format

  const fkOn = db.prepare('PRAGMA foreign_keys').get().foreign_keys === 1;
  db.exec('PRAGMA foreign_keys = OFF'); // sans effet dans une transaction : à faire avant BEGIN
  try {
    transaction(db, () => {
      db.exec('DROP TABLE IF EXISTS users_new');
      db.exec(USERS_TABLE('users_new'));
      const op = (p) => (p === 'all_devices'
        ? "CASE WHEN role IN ('operator', 'viewer') THEN 1 ELSE 0 END"
        : "CASE WHEN role = 'operator' THEN 1 ELSE 0 END");
      db.exec(`INSERT INTO users_new (id, username, password_hash, role,
          ${PERMISSION_COLUMNS.map((p) => `perm_${p}`).join(', ')}, created_at, last_login)
        SELECT id, username, password_hash, CASE WHEN role = 'admin' THEN 'admin' ELSE 'user' END,
          ${PERMISSION_COLUMNS.map(op).join(', ')}, created_at, last_login
        FROM users`);
      db.exec('DROP TABLE users');
      db.exec('ALTER TABLE users_new RENAME TO users');
      // Les références users(id) de sessions, commands et user_devices doivent toutes être résolues
      const broken = db.prepare('PRAGMA foreign_key_check').all().filter((r) => r.parent === 'users');
      if (broken.length) {
        throw new Error(`Migration des utilisateurs : ${broken.length} référence(s) invalide(s) (${[...new Set(broken.map((r) => r.table))].join(', ')})`);
      }
    });
  } finally {
    if (fkOn) db.exec('PRAGMA foreign_keys = ON');
  }
}

/**
 * Double authentification (TOTP) et limite des essais de connexion (src/twoFactor.js, src/loginGuard.js).
 *   users.totp_secret    : secret base32 de l'authentificateur (NULL tant que la 2FA n'est pas configurée)
 *   users.totp_enabled   : 1 = 2FA active ; 0 = à configurer à la prochaine connexion (comptes existants inclus)
 *   users.totp_last_step : dernier pas de temps (30 s) accepté, pour refuser la réutilisation d'un code
 *   recovery_codes       : codes de secours hachés, à usage unique (used_at renseigné une fois utilisé)
 *   login_attempts       : échecs de connexion par clé « user:<identifiant> » ou « ip:<adresse> »
 * Colonnes ajoutées par ALTER TABLE (pas de reconstruction de users) ; sans effet si déjà présentes.
 */
function migrateTwoFactor(db) {
  const columns = db.prepare('PRAGMA table_info(users)').all().map((c) => c.name);
  if (!columns.includes('totp_secret')) db.exec('ALTER TABLE users ADD COLUMN totp_secret TEXT');
  if (!columns.includes('totp_enabled')) {
    db.exec('ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0, 1))');
  }
  if (!columns.includes('totp_last_step')) db.exec('ALTER TABLE users ADD COLUMN totp_last_step INTEGER');
  db.exec(`
    CREATE TABLE IF NOT EXISTS recovery_codes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      code_hash TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      used_at INTEGER
    );
    CREATE INDEX IF NOT EXISTS idx_recovery_codes_user ON recovery_codes(user_id);

    CREATE TABLE IF NOT EXISTS login_attempts (
      key TEXT PRIMARY KEY,
      failures INTEGER NOT NULL DEFAULT 0,
      last_failure INTEGER NOT NULL,
      locked_until INTEGER,
      username TEXT
    );
  `);
}

/** Exécute fn dans une transaction. */
function transaction(db, fn) {
  db.exec('BEGIN');
  try {
    const r = fn();
    db.exec('COMMIT');
    return r;
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }
}

module.exports = { openDatabase, transaction, PERMISSION_COLUMNS };
