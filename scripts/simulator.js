#!/usr/bin/env node
'use strict';

/**
 * Simulateur de boîtier Teltonika FMM920.
 *
 *   node scripts/simulator.js --imei 356307042441013 --transport tcp --codec 8E
 *
 * Options :
 *   --host 127.0.0.1   --port 5027   --transport tcp|udp   --codec 8|8E|16
 *   --imei <15 chiffres>   --interval 5 (secondes)   --records 1 (par envoi)
 *   --lat 48.8566 --lng 2.3522 (point de départ)   --count 0 (0 = infini)
 * Répond aux commandes Codec 12 (getinfo, getgps, getver, getstatus, …).
 */

const net = require('node:net');
const dgram = require('node:dgram');
const codec = require('../src/teltonika/codec');

const args = Object.fromEntries(
  process.argv.slice(2).reduce((acc, a, i, arr) => (a.startsWith('--') ? [...acc, [a.slice(2), arr[i + 1]]] : acc), []),
);
const opt = {
  host: args.host || '127.0.0.1',
  port: Number(args.port || 5027),
  transport: (args.transport || 'tcp').toLowerCase(),
  codec: (args.codec || '8E').toUpperCase(),
  imei: args.imei || '356307042441013',
  interval: Number(args.interval || 5),
  records: Number(args.records || 1),
  lat: Number(args.lat || 48.8566),
  lng: Number(args.lng || 2.3522),
  count: Number(args.count || 0),
};
const codecId = { 8: codec.CODEC.C8, '8E': codec.CODEC.C8E, 16: codec.CODEC.C16 }[opt.codec];
if (!codecId) throw new Error('Codec invalide');

// Trajet : boucle autour du point de départ
let heading = Math.random() * 360;
let pos = { lat: opt.lat, lng: opt.lng };
let odometer = 0;
let ignition = 1;
let tick = 0;

function nextRecord() {
  tick++;
  const stopped = tick % 20 >= 17; // arrêt périodique
  ignition = stopped ? 0 : 1;
  const speed = stopped ? 0 : 30 + Math.round(Math.random() * 40);
  heading = (heading + (Math.random() * 40 - 20) + 360) % 360;
  const km = (speed * opt.interval) / 3600 / opt.records;
  pos = {
    lat: pos.lat + (km / 111.32) * Math.cos((heading * Math.PI) / 180),
    lng: pos.lng + (km / (111.32 * Math.cos((pos.lat * Math.PI) / 180))) * Math.sin((heading * Math.PI) / 180),
  };
  odometer += km * 1000;
  return {
    timestamp: Date.now(),
    priority: 0,
    gps: { lat: pos.lat, lng: pos.lng, altitude: 35 + Math.round(Math.random() * 10), angle: Math.round(heading), satellites: 9 + (tick % 4), speed },
    eventIoId: 0,
    generationType: 7,
    io: {
      239: { size: 1, value: ignition },
      240: { size: 1, value: speed > 0 ? 1 : 0 },
      21: { size: 1, value: 4 },
      69: { size: 1, value: 1 },
      200: { size: 1, value: 0 },
      113: { size: 1, value: 100 },
      24: { size: 2, value: speed },
      66: { size: 2, value: ignition ? 13800 + Math.round(Math.random() * 400) : 12400 },
      67: { size: 2, value: 4100 },
      181: { size: 2, value: 9 },
      182: { size: 2, value: 7 },
      16: { size: 4, value: Math.round(odometer) },
      199: { size: 4, value: Math.round(odometer) },
      241: { size: 4, value: 20801 },
    },
  };
}

function answer(cmd) {
  const c = cmd.trim().toLowerCase();
  if (c === 'getgps') return `GPS:1 Sat:10 Lat:${pos.lat.toFixed(6)} Long:${pos.lng.toFixed(6)} Alt:40 Speed:0 Dir:${Math.round(heading)} Date: ${new Date().toISOString()}`;
  if (c === 'getver') return 'Code Ver:03.27.07 Device IMEI:' + opt.imei + ' Device ID:000000 Modem App Ver:simulateur';
  if (c === 'getinfo') return `INI:${new Date().toISOString()} RST:0 ERR:0 SR:0 BR:0 CF:0 FG:0 FL:0 TU:0/0 UT:0 SMS:0 NOGPS:0:0 GPS:3 SAT:10 RS:3 RF:0 SF:0 MD:0`;
  if (c === 'getstatus') return 'Data Link: 1 GPRS: 1 Phone: 0 SIM: 0 OP: 20801 Signal: 4 NewSMS: 0 Roaming: 0 SMSFull: 0 LAC: 1 Cell ID: 1 NetType: 1 FwUpd:-';
  if (c === 'getrecord') return 'Record sent';
  if (c.startsWith('setdigout')) return `DOUT1:${c.split(' ')[1] === '1' ? 'ON' : 'OFF'} Timeout:INFINITY`;
  return `Simulateur : commande « ${cmd} » reçue`;
}

function buildAvl() {
  const recs = Array.from({ length: opt.records }, nextRecord);
  return codec.buildAvlDataField(codecId, recs);
}

let sent = 0;
const done = () => opt.count && sent >= opt.count;

if (opt.transport === 'tcp') {
  const sock = net.connect(opt.port, opt.host, () => {
    console.log(`[sim] TCP connecté à ${opt.host}:${opt.port}, IMEI ${opt.imei}, Codec ${opt.codec}`);
    sock.write(codec.buildImeiPacket(opt.imei));
  });
  let accepted = false;
  let buf = Buffer.alloc(0);
  let timer = null;
  const send = () => {
    if (done()) { clearInterval(timer); sock.end(); return; }
    sock.write(codec.wrapTcp(buildAvl()));
    sent++;
  };
  sock.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    if (!accepted) {
      const ok = buf[0] === 0x01;
      buf = buf.subarray(1);
      if (!ok) { console.error('[sim] IMEI refusé par le serveur'); sock.end(); return; }
      accepted = true;
      console.log('[sim] IMEI accepté');
      send();
      timer = setInterval(send, opt.interval * 1000);
    }
    while (buf.length >= 4) {
      if (buf.readUInt32BE(0) === 0 && buf.length >= 8) {
        // Probable trame Codec 12
        const frame = codec.tryParseTcpFrame(buf);
        if (!frame) return;
        buf = buf.subarray(frame.consumed);
        if (frame.packet?.kind === 'command') {
          const cmd = frame.packet.messages[0].text;
          console.log(`[sim] commande reçue : ${cmd}`);
          sock.write(codec.wrapTcp(codec.buildCodec12Body(answer(cmd), 0x06)));
          if (cmd.trim().toLowerCase() === 'getrecord') send(); // envoi immédiat d'une position
        }
      } else {
        console.log(`[sim] ack : ${buf.readUInt32BE(0)} enregistrement(s)`);
        buf = buf.subarray(4);
      }
    }
  });
  sock.on('close', () => { console.log('[sim] connexion fermée'); process.exit(0); });
  sock.on('error', (e) => { console.error(`[sim] ${e.message}`); process.exit(1); });
} else {
  const sock = dgram.createSocket('udp4');
  let packetId = 0;
  const send = () => {
    if (done()) { setTimeout(() => process.exit(0), 1000); return; }
    packetId = (packetId + 1) & 0xffff;
    sock.send(codec.wrapUdp(buildAvl(), opt.imei, packetId, packetId & 0xff), opt.port, opt.host);
    sent++;
  };
  sock.on('message', (msg) => {
    if (msg.length === 7) {
      console.log(`[sim] ack UDP paquet ${msg.readUInt16BE(2)} : ${msg[6]} enregistrement(s)`);
      return;
    }
    try {
      const p = codec.parseUdpPacket(msg);
      if (p.packet.kind === 'command') {
        const cmd = p.packet.messages[0].text;
        console.log(`[sim] commande reçue : ${cmd}`);
        sock.send(codec.wrapUdp(codec.buildCodec12Body(answer(cmd), 0x06), opt.imei, p.packetId, p.avlPacketId), opt.port, opt.host);
        if (cmd.trim().toLowerCase() === 'getrecord') send();
      }
    } catch (e) {
      console.error(`[sim] datagramme illisible : ${e.message}`);
    }
  });
  console.log(`[sim] UDP vers ${opt.host}:${opt.port}, IMEI ${opt.imei}, Codec ${opt.codec}`);
  send();
  setInterval(send, opt.interval * 1000);
}
