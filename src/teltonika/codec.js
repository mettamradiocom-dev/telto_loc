'use strict';

/**
 * Décodage / encodage des protocoles Teltonika :
 *  - Codec 8        (0x08)  IO ID sur 1 octet
 *  - Codec 8 Extended (0x8E) IO ID sur 2 octets + éléments de longueur variable
 *  - Codec 16       (0x10)  IO ID sur 2 octets + Generation Type
 *  - Codec 12       (0x0C)  commandes / réponses GPRS
 * Transport TCP (préambule + CRC) et UDP (en-tête de canal UDP, sans CRC).
 */

const { crc16ibm } = require('./crc');

const CODEC = {
  C8: 0x08,
  C8E: 0x8e,
  C16: 0x10,
  C12: 0x0c,
};

const CODEC_LABEL = {
  [CODEC.C8]: '8',
  [CODEC.C8E]: '8E',
  [CODEC.C16]: '16',
  [CODEC.C12]: '12',
};

const GENERATION_TYPE = {
  0: 'On Exit',
  1: 'On Entrance',
  2: 'On Both',
  3: 'Reserved',
  4: 'Hysteresis',
  5: 'On Change',
  6: 'Eventual',
  7: 'Periodical',
};

class ProtocolError extends Error {}

/** Lecteur binaire avec contrôle des bornes. */
class Reader {
  constructor(buf, offset = 0, end = buf.length) {
    this.buf = buf;
    this.pos = offset;
    this.end = end;
  }
  need(n) {
    if (this.pos + n > this.end) {
      throw new ProtocolError(`Trame tronquée (besoin de ${n} octet(s) à la position ${this.pos})`);
    }
  }
  u8() { this.need(1); return this.buf.readUInt8(this.pos++); }
  u16() { this.need(2); const v = this.buf.readUInt16BE(this.pos); this.pos += 2; return v; }
  i16() { this.need(2); const v = this.buf.readInt16BE(this.pos); this.pos += 2; return v; }
  u32() { this.need(4); const v = this.buf.readUInt32BE(this.pos); this.pos += 4; return v; }
  i32() { this.need(4); const v = this.buf.readInt32BE(this.pos); this.pos += 4; return v; }
  u64() { this.need(8); const v = this.buf.readBigUInt64BE(this.pos); this.pos += 8; return v; }
  bytes(n) { this.need(n); const v = this.buf.subarray(this.pos, this.pos + n); this.pos += n; return v; }
}

function bigToJs(v) {
  return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v.toString();
}

/**
 * Lit un bloc d'éléments IO de taille fixe (1, 2, 4 ou 8 octets).
 * Les valeurs sont stockées non signées ; l'interprétation signée/échelle
 * est faite par le dictionnaire IO.
 */
function readFixedIo(r, size, idSize, countSize, target) {
  const count = countSize === 2 ? r.u16() : r.u8();
  for (let i = 0; i < count; i++) {
    const id = idSize === 2 ? r.u16() : r.u8();
    let value;
    switch (size) {
      case 1: value = r.u8(); break;
      case 2: value = r.u16(); break;
      case 4: value = r.u32(); break;
      case 8: value = bigToJs(r.u64()); break;
      default: throw new ProtocolError(`Taille IO invalide ${size}`);
    }
    target[id] = { size, value };
  }
  return count;
}

/** Lit un enregistrement AVL complet selon le codec. */
function readAvlRecord(r, codecId) {
  const timestamp = bigToJs(r.u64());
  const priority = r.u8();

  const lng = r.i32() / 1e7;
  const lat = r.i32() / 1e7;
  const altitude = r.i16();
  const angle = r.u16();
  const satellites = r.u8();
  const speed = r.u16();

  const io = {};
  let eventIoId;
  let generationType = null;

  if (codecId === CODEC.C8) {
    eventIoId = r.u8();
    r.u8(); // nombre total d'IO
    readFixedIo(r, 1, 1, 1, io);
    readFixedIo(r, 2, 1, 1, io);
    readFixedIo(r, 4, 1, 1, io);
    readFixedIo(r, 8, 1, 1, io);
  } else if (codecId === CODEC.C8E) {
    eventIoId = r.u16();
    r.u16(); // nombre total d'IO
    readFixedIo(r, 1, 2, 2, io);
    readFixedIo(r, 2, 2, 2, io);
    readFixedIo(r, 4, 2, 2, io);
    readFixedIo(r, 8, 2, 2, io);
    const nx = r.u16();
    for (let i = 0; i < nx; i++) {
      const id = r.u16();
      const len = r.u16();
      io[id] = { size: 'X', value: r.bytes(len).toString('hex') };
    }
  } else if (codecId === CODEC.C16) {
    eventIoId = r.u16();
    generationType = r.u8();
    r.u8(); // nombre total d'IO
    readFixedIo(r, 1, 2, 1, io);
    readFixedIo(r, 2, 2, 1, io);
    readFixedIo(r, 4, 2, 1, io);
    readFixedIo(r, 8, 2, 1, io);
  } else {
    throw new ProtocolError(`Codec AVL non supporté: 0x${codecId.toString(16)}`);
  }

  const valid = !(lat === 0 && lng === 0);

  return {
    timestamp,
    priority,
    gps: { lat, lng, altitude, angle, satellites, speed, valid },
    eventIoId,
    generationType,
    generationTypeLabel: generationType === null ? null : GENERATION_TYPE[generationType] ?? null,
    io,
  };
}

/**
 * Décode le "data field" à partir de l'octet Codec ID jusqu'au "Number of Data 2".
 * Retourne soit { kind: 'avl', ... } soit { kind: 'command', ... } (Codec 12).
 */
function parseDataField(buf, start = 0, end = buf.length) {
  const r = new Reader(buf, start, end);
  const codecId = r.u8();

  if (codecId === CODEC.C12) {
    const qty1 = r.u8();
    const messages = [];
    for (let i = 0; i < qty1; i++) {
      const type = r.u8();
      const size = r.u32();
      messages.push({ type, text: r.bytes(size).toString('utf8') });
    }
    const qty2 = r.u8();
    if (qty1 !== qty2) throw new ProtocolError('Codec 12: quantités incohérentes');
    return { kind: 'command', codecId, codec: '12', messages, bytesRead: r.pos - start };
  }

  if (![CODEC.C8, CODEC.C8E, CODEC.C16].includes(codecId)) {
    throw new ProtocolError(`Codec inconnu: 0x${codecId.toString(16)}`);
  }

  const n1 = r.u8();
  const records = [];
  for (let i = 0; i < n1; i++) records.push(readAvlRecord(r, codecId));
  const n2 = r.u8();
  if (n1 !== n2) throw new ProtocolError(`Nombre d'enregistrements incohérent (${n1} / ${n2})`);

  return { kind: 'avl', codecId, codec: CODEC_LABEL[codecId], records, bytesRead: r.pos - start };
}

/* ------------------------------------------------------------------ */
/* TCP                                                                 */
/* ------------------------------------------------------------------ */

/**
 * Tente d'extraire le paquet IMEI de connexion TCP (2 octets longueur + IMEI ASCII).
 * Retourne null si les données sont incomplètes.
 */
function tryParseImeiPacket(buf) {
  if (buf.length < 2) return null;
  const len = buf.readUInt16BE(0);
  if (len === 0 || len > 32) throw new ProtocolError(`Longueur IMEI invalide: ${len}`);
  if (buf.length < 2 + len) return null;
  const imei = buf.subarray(2, 2 + len).toString('ascii');
  if (!/^\d{1,20}$/.test(imei)) throw new ProtocolError(`IMEI invalide: ${JSON.stringify(imei)}`);
  return { imei, consumed: 2 + len };
}

/**
 * Tente d'extraire une trame TCP (préambule 0x00000000 + longueur + données + CRC).
 * Retourne null si les données sont incomplètes, sinon
 * { consumed, crcOk, packet } où packet est le résultat de parseDataField.
 */
function tryParseTcpFrame(buf) {
  if (buf.length < 8) return null;
  const preamble = buf.readUInt32BE(0);
  if (preamble !== 0) throw new ProtocolError('Préambule TCP invalide');
  const dataLength = buf.readUInt32BE(4);
  if (dataLength > 1024 * 1024) throw new ProtocolError(`Longueur de trame aberrante: ${dataLength}`);
  const total = 8 + dataLength + 4;
  if (buf.length < total) return null;

  const crcReceived = buf.readUInt32BE(8 + dataLength) & 0xffff;
  const crcComputed = crc16ibm(buf, 8, 8 + dataLength);
  const crcOk = crcReceived === crcComputed;

  let packet = null;
  let error = null;
  if (crcOk) {
    try {
      packet = parseDataField(buf, 8, 8 + dataLength);
    } catch (e) {
      error = e;
    }
  }
  return { consumed: total, crcOk, packet, error };
}

/** Accusé de réception TCP AVL : nombre d'enregistrements acceptés (4 octets). */
function buildTcpAck(count) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(count, 0);
  return b;
}

/** Corps Codec 12 (à partir du Codec ID jusqu'à Command Quantity 2). */
function buildCodec12Body(text, type = 0x05) {
  const cmd = Buffer.from(text, 'ascii');
  const body = Buffer.alloc(1 + 1 + 1 + 4 + cmd.length + 1);
  let o = 0;
  body.writeUInt8(CODEC.C12, o++);
  body.writeUInt8(1, o++);
  body.writeUInt8(type, o++);
  body.writeUInt32BE(cmd.length, o); o += 4;
  cmd.copy(body, o); o += cmd.length;
  body.writeUInt8(1, o);
  return body;
}

/** Trame TCP Codec 12 complète (commande serveur -> boîtier). */
function buildTcpCommand(text) {
  const body = buildCodec12Body(text, 0x05);
  const frame = Buffer.alloc(8 + body.length + 4);
  frame.writeUInt32BE(0, 0);
  frame.writeUInt32BE(body.length, 4);
  body.copy(frame, 8);
  frame.writeUInt32BE(crc16ibm(body), 8 + body.length);
  return frame;
}

/**
 * Construit une trame TCP AVL (utilisé par le simulateur et les tests).
 * records: [{ timestamp, priority, gps:{lat,lng,altitude,angle,satellites,speed}, eventIoId, generationType, io:{id:{size,value}} }]
 */
function buildAvlDataField(codecId, records) {
  const parts = [Buffer.from([codecId, records.length])];
  const idSize = codecId === CODEC.C8 ? 1 : 2;
  const cntSize = codecId === CODEC.C8E ? 2 : 1;

  const num = (v, size) => {
    const b = Buffer.alloc(size);
    if (size === 1) b.writeUInt8(v);
    else if (size === 2) b.writeUInt16BE(v);
    else if (size === 4) b.writeUInt32BE(v);
    else if (size === 8) b.writeBigUInt64BE(BigInt(v));
    return b;
  };

  for (const rec of records) {
    const h = Buffer.alloc(8 + 1 + 15);
    let o = 0;
    h.writeBigUInt64BE(BigInt(rec.timestamp), o); o += 8;
    h.writeUInt8(rec.priority || 0, o++);
    h.writeInt32BE(Math.round(rec.gps.lng * 1e7), o); o += 4;
    h.writeInt32BE(Math.round(rec.gps.lat * 1e7), o); o += 4;
    h.writeInt16BE(rec.gps.altitude || 0, o); o += 2;
    h.writeUInt16BE(rec.gps.angle || 0, o); o += 2;
    h.writeUInt8(rec.gps.satellites || 0, o++);
    h.writeUInt16BE(rec.gps.speed || 0, o); o += 2;
    parts.push(h);

    const entries = Object.entries(rec.io || {}).map(([id, e]) => ({ id: Number(id), ...e }));
    const groups = { 1: [], 2: [], 4: [], 8: [], X: [] };
    for (const e of entries) groups[e.size].push(e);
    if (codecId !== CODEC.C8E && groups.X.length) throw new Error('IO variables réservés au Codec 8E');

    parts.push(num(rec.eventIoId || 0, idSize));
    if (codecId === CODEC.C16) parts.push(num(rec.generationType ?? 7, 1));
    parts.push(num(entries.length, cntSize));
    for (const size of [1, 2, 4, 8]) {
      parts.push(num(groups[size].length, cntSize));
      for (const e of groups[size]) {
        parts.push(num(e.id, idSize));
        parts.push(num(e.value, size));
      }
    }
    if (codecId === CODEC.C8E) {
      parts.push(num(groups.X.length, 2));
      for (const e of groups.X) {
        const v = Buffer.from(e.value, 'hex');
        parts.push(num(e.id, 2), num(v.length, 2), v);
      }
    }
  }
  parts.push(Buffer.from([records.length]));
  return Buffer.concat(parts);
}

function wrapTcp(body) {
  const frame = Buffer.alloc(8 + body.length + 4);
  frame.writeUInt32BE(0, 0);
  frame.writeUInt32BE(body.length, 4);
  body.copy(frame, 8);
  frame.writeUInt32BE(crc16ibm(body), 8 + body.length);
  return frame;
}

function buildImeiPacket(imei) {
  const b = Buffer.alloc(2 + imei.length);
  b.writeUInt16BE(imei.length, 0);
  b.write(imei, 2, 'ascii');
  return b;
}

/* ------------------------------------------------------------------ */
/* UDP                                                                 */
/* ------------------------------------------------------------------ */

/**
 * Datagramme UDP Teltonika :
 *  Length(2) | Packet ID(2) | Not usable byte(1) | AVL packet ID(1) |
 *  IMEI length(2) | IMEI | Codec ID ... Number of Data 2
 */
function parseUdpPacket(buf) {
  const r = new Reader(buf);
  const length = r.u16();
  if (length + 2 > buf.length) throw new ProtocolError('Datagramme UDP tronqué');
  const packetId = r.u16();
  const packetType = r.u8();
  const avlPacketId = r.u8();
  const imeiLen = r.u16();
  const imei = r.bytes(imeiLen).toString('ascii');
  if (!/^\d{1,20}$/.test(imei)) throw new ProtocolError(`IMEI invalide: ${JSON.stringify(imei)}`);
  const packet = parseDataField(buf, r.pos, 2 + length);
  return { packetId, packetType, avlPacketId, imei, packet };
}

/** Accusé UDP : Length(2)=5 | Packet ID(2) | 0x01 | AVL packet ID(1) | nb acceptés(1) */
function buildUdpAck(packetId, avlPacketId, count) {
  const b = Buffer.alloc(7);
  b.writeUInt16BE(5, 0);
  b.writeUInt16BE(packetId, 2);
  b.writeUInt8(0x01, 4);
  b.writeUInt8(avlPacketId & 0xff, 5);
  b.writeUInt8(count & 0xff, 6);
  return b;
}

/** Enveloppe UDP générique (utilisée pour les commandes Codec 12 et le simulateur). */
function wrapUdp(body, imei, packetId, avlPacketId) {
  const imeiBuf = Buffer.from(imei, 'ascii');
  const inner = Buffer.alloc(2 + 1 + 1 + 2 + imeiBuf.length);
  let o = 0;
  inner.writeUInt16BE(packetId & 0xffff, o); o += 2;
  inner.writeUInt8(0x01, o++);
  inner.writeUInt8(avlPacketId & 0xff, o++);
  inner.writeUInt16BE(imeiBuf.length, o); o += 2;
  imeiBuf.copy(inner, o);
  const len = Buffer.alloc(2);
  len.writeUInt16BE(inner.length + body.length);
  return Buffer.concat([len, inner, body]);
}

function buildUdpCommand(text, imei, packetId, avlPacketId) {
  return wrapUdp(buildCodec12Body(text, 0x05), imei, packetId, avlPacketId);
}

module.exports = {
  CODEC,
  CODEC_LABEL,
  GENERATION_TYPE,
  ProtocolError,
  parseDataField,
  tryParseImeiPacket,
  tryParseTcpFrame,
  buildTcpAck,
  buildTcpCommand,
  buildCodec12Body,
  buildAvlDataField,
  buildImeiPacket,
  wrapTcp,
  parseUdpPacket,
  buildUdpAck,
  buildUdpCommand,
  wrapUdp,
};
