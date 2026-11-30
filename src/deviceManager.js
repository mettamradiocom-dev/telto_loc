'use strict';

const { EventEmitter } = require('node:events');
const { transaction } = require('./db');
const { describeIo } = require('./teltonika/ioElements');
const { FailureLog } = require('./failureLog');

/**
 * Cœur métier : authentification des boîtiers, stockage des positions,
 * file d'attente des commandes Codec 12 et suivi des connexions.
 */
class DeviceManager extends EventEmitter {
  constructor(db, config, logger = console) {
    super();
    this.db = db;
    this.config = config;
    this.log = logger;
    /** imei -> { transport, ip, send(text): boolean, since } */
    this.links = new Map();
    this.failures = new FailureLog(db, logger);

    this.stmt = {
      byImei: db.prepare('SELECT * FROM devices WHERE imei = ?'),
      byId: db.prepare('SELECT * FROM devices WHERE id = ?'),
      all: db.prepare('SELECT * FROM devices ORDER BY name COLLATE NOCASE'),
      insertPos: db.prepare(`INSERT INTO positions (device_id, ts, received_at, lat, lng, altitude, angle,
        satellites, speed, valid, priority, event_io, generation_type, codec, transport, io)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
      touch: db.prepare('UPDATE devices SET last_seen = ?, last_ip = ?, last_transport = ? WHERE id = ?'),
      updateLast: db.prepare(`UPDATE devices SET last_codec = ?, last_fix_time = ?, last_lat = ?, last_lng = ?,
        last_altitude = ?, last_angle = ?, last_satellites = ?, last_speed = ?, last_io = ? WHERE id = ?`),
      updateCodecIo: db.prepare('UPDATE devices SET last_codec = ?, last_io = ? WHERE id = ?'),
      insertCmd: db.prepare(`INSERT INTO commands (device_id, user_id, command, status, created_at)
        VALUES (?, ?, ?, 'pending', ?)`),
      cmdById: db.prepare(`SELECT c.*, u.username FROM commands c LEFT JOIN users u ON u.id = c.user_id WHERE c.id = ?`),
      nextPending: db.prepare(`SELECT * FROM commands WHERE device_id = ? AND status = 'pending' ORDER BY id LIMIT 1`),
      outstanding: db.prepare(`SELECT * FROM commands WHERE device_id = ? AND status = 'sent' ORDER BY id LIMIT 1`),
      markSent: db.prepare(`UPDATE commands SET status = 'sent', sent_at = ? WHERE id = ?`),
      markAnswered: db.prepare(`UPDATE commands SET status = 'answered', response = ?, answered_at = ? WHERE id = ?`),
      timedOut: db.prepare(`SELECT id, device_id FROM commands WHERE status = 'sent' AND sent_at < ?`),
      markTimeout: db.prepare(`UPDATE commands SET status = 'timeout' WHERE id = ?`),
      purgePositions: db.prepare('DELETE FROM positions WHERE received_at < ?'),
    };

    this.timer = setInterval(() => this.housekeeping(), 15 * 1000);
    this.timer.unref();
  }

  /* ---------------- Authentification des boîtiers ---------------- */

  /**
   * Vérifie qu'un IMEI est autorisé à émettre sur ce transport.
   * peer = { address, port }. Retourne { device } ou { error }.
   */
  authorize(imei, transport, peer) {
    const device = this.stmt.byImei.get(imei);
    let kind = null;
    let reason = null;
    if (!device) {
      kind = 'unknown_imei';
      reason = 'IMEI non enregistré';
    } else if (!device.enabled) {
      kind = 'disabled';
      reason = `Matériel « ${device.name} » désactivé`;
    } else if (device.transport !== transport) {
      kind = 'transport_mismatch';
      reason = `Protocole ${transport.toUpperCase()} refusé : « ${device.name} » est configuré en ${device.transport.toUpperCase()}`;
    }
    if (reason) {
      this.recordFailure({ transport, address: peer.address, port: peer.port, kind, imei, message: `refusé : ${reason}` });
      return { error: reason };
    }
    return { device };
  }

  /** Journalise une connexion échouée et prévient l'interface. */
  recordFailure(entry) {
    if (this.closed) return null;
    try {
      const row = this.failures.record(entry);
      if (row) this.emit('failure', row);
      return row;
    } catch (e) {
      this.log.error(`Journal des connexions : ${e.message}`);
      return null;
    }
  }

  /* ---------------- Liaisons (connexions) ---------------- */

  attach(device, link) {
    const previous = this.links.get(device.imei);
    this.links.set(device.imei, { ...link, since: previous && previous.ip === link.ip ? previous.since : Date.now() });
    this.stmt.touch.run(Date.now(), link.ip, link.transport, device.id);
    if (!previous || previous.ip !== link.ip) this.emitDevice(device.id);
  }

  detach(imei, link) {
    if (this.closed) return;
    const current = this.links.get(imei);
    if (current && (!link || current.send === link.send)) {
      this.links.delete(imei);
      const d = this.stmt.byImei.get(imei);
      if (d) this.emitDevice(d.id);
    }
  }

  isConnected(imei) {
    const link = this.links.get(imei);
    if (!link) return false;
    if (link.transport === 'udp') {
      const d = this.stmt.byImei.get(imei);
      return !!d && Date.now() - (d.last_seen || 0) < this.config.offlineAfterSeconds * 1000;
    }
    return true;
  }

  /* ---------------- Données AVL ---------------- */

  /** Stocke les enregistrements AVL et retourne le nombre acceptés. */
  handleAvl(device, packet, transport, ip) {
    const now = Date.now();
    const records = [...packet.records].sort((a, b) => a.timestamp - b.timestamp);

    this.codecWarned = this.codecWarned || new Map();
    if (packet.codec !== device.codec && this.codecWarned.get(device.imei) !== packet.codec) {
      this.codecWarned.set(device.imei, packet.codec);
      this.log.warn(`[${transport}] ${device.imei} envoie en Codec ${packet.codec} (configuré : ${device.codec})`);
    }

    transaction(this.db, () => {
      for (const r of records) {
        const g = r.gps;
        this.stmt.insertPos.run(
          device.id, r.timestamp, now, g.lat, g.lng, g.altitude, g.angle, g.satellites, g.speed,
          g.valid ? 1 : 0, r.priority, r.eventIoId, r.generationType, packet.codec, transport,
          JSON.stringify(r.io),
        );
      }

      const fresh = this.stmt.byId.get(device.id);
      let lastIo = {};
      try { lastIo = JSON.parse(fresh.last_io || '{}'); } catch { lastIo = {}; }
      for (const r of records) {
        if (!fresh.last_fix_time || r.timestamp >= fresh.last_fix_time) Object.assign(lastIo, r.io);
      }

      const latest = [...records].reverse().find((r) => r.gps.valid);
      if (latest && (!fresh.last_fix_time || latest.timestamp >= fresh.last_fix_time)) {
        const g = latest.gps;
        this.stmt.updateLast.run(packet.codec, latest.timestamp, g.lat, g.lng, g.altitude, g.angle,
          g.satellites, g.speed, JSON.stringify(lastIo), device.id);
      } else {
        this.stmt.updateCodecIo.run(packet.codec, JSON.stringify(lastIo), device.id);
      }
      this.stmt.touch.run(now, ip, transport, device.id);
    });

    this.emitDevice(device.id, records.length);
    return records.length;
  }

  /* ---------------- Commandes Codec 12 ---------------- */

  queueCommand(deviceId, userId, text) {
    const info = this.stmt.insertCmd.run(deviceId, userId, text, Date.now());
    const id = Number(info.lastInsertRowid);
    this.emitCommand(id);
    const device = this.stmt.byId.get(deviceId);
    if (device) this.flushCommands(device);
    return this.stmt.cmdById.get(id);
  }

  /** Envoie la prochaine commande en attente si le boîtier est joignable et libre. */
  flushCommands(device) {
    const link = this.links.get(device.imei);
    if (!link || !this.isConnected(device.imei)) return;
    if (this.stmt.outstanding.get(device.id)) return; // une commande à la fois
    const cmd = this.stmt.nextPending.get(device.id);
    if (!cmd) return;
    try {
      if (link.send(cmd.command)) {
        this.stmt.markSent.run(Date.now(), cmd.id);
        this.log.info(`[${link.transport}] ${device.imei} <- commande #${cmd.id} "${cmd.command}"`);
        this.emitCommand(cmd.id);
      }
    } catch (e) {
      this.log.error(`Envoi commande #${cmd.id} impossible : ${e.message}`);
    }
  }

  handleCommandResponse(device, packet) {
    const text = packet.messages.map((m) => m.text).join('\n');
    const cmd = this.stmt.outstanding.get(device.id);
    this.log.info(`${device.imei} -> réponse : ${text}`);
    if (cmd) {
      this.stmt.markAnswered.run(text, Date.now(), cmd.id);
      this.emitCommand(cmd.id);
    }
    this.flushCommands(device);
  }

  /* ---------------- Maintenance ---------------- */

  housekeeping() {
    const limit = Date.now() - this.config.commandTimeoutSeconds * 1000;
    for (const row of this.stmt.timedOut.all(limit)) {
      this.stmt.markTimeout.run(row.id);
      this.emitCommand(row.id);
      const d = this.stmt.byId.get(row.device_id);
      if (d) this.flushCommands(d);
    }
    // Liens UDP expirés
    for (const [imei, link] of this.links) {
      if (link.transport === 'udp' && !this.isConnected(imei)) this.detach(imei);
    }
  }

  close() {
    this.closed = true;
    clearInterval(this.timer);
    this.links.clear();
  }

  purgeOldFailures() {
    return this.failures.purge(this.config.failureRetentionDays);
  }

  purgeOldPositions() {
    if (!this.config.retentionDays) return 0;
    const limit = Date.now() - this.config.retentionDays * 86400 * 1000;
    return Number(this.stmt.purgePositions.run(limit).changes);
  }

  /* ---------------- Sérialisation / évènements ---------------- */

  serialize(d) {
    if (!d) return null;
    let io = {};
    try { io = JSON.parse(d.last_io || '{}'); } catch { io = {}; }
    const recent = d.last_seen && Date.now() - d.last_seen < this.config.offlineAfterSeconds * 1000;
    const link = this.links.get(d.imei);
    return {
      id: d.id,
      name: d.name,
      imei: d.imei,
      model: d.model,
      transport: d.transport,
      codec: d.codec,
      phone: d.phone,
      description: d.description,
      color: d.color,
      enabled: !!d.enabled,
      createdAt: d.created_at,
      lastSeen: d.last_seen,
      lastIp: d.last_ip,
      lastTransport: d.last_transport,
      lastCodec: d.last_codec,
      codecMismatch: !!d.last_codec && d.last_codec !== d.codec,
      connected: !!link && this.isConnected(d.imei),
      online: !!link || !!recent,
      position: d.last_lat === null || d.last_lat === undefined ? null : {
        time: d.last_fix_time,
        lat: d.last_lat,
        lng: d.last_lng,
        altitude: d.last_altitude,
        angle: d.last_angle,
        satellites: d.last_satellites,
        speed: d.last_speed,
      },
      io: describeIo(io),
    };
  }

  getAll() {
    return this.stmt.all.all().map((d) => this.serialize(d));
  }

  getById(id) {
    return this.serialize(this.stmt.byId.get(id));
  }

  emitDevice(id, newRecords = 0) {
    const d = this.getById(id);
    if (d) this.emit('device', { device: d, newRecords });
  }

  emitCommand(id) {
    const c = this.stmt.cmdById.get(id);
    if (c) this.emit('command', serializeCommand(c));
  }
}

function serializeCommand(c) {
  return {
    id: c.id,
    deviceId: c.device_id,
    user: c.username || null,
    command: c.command,
    status: c.status,
    response: c.response,
    createdAt: c.created_at,
    sentAt: c.sent_at,
    answeredAt: c.answered_at,
  };
}

module.exports = { DeviceManager, serializeCommand };
