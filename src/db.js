'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
  created_at INTEGER NOT NULL,
  last_login INTEGER
);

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

module.exports = { openDatabase, transaction };
