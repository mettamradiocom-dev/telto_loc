'use strict';

const dgram = require('node:dgram');
const codec = require('./codec');
const { toHex } = require('../failureLog');

/**
 * Serveur UDP Teltonika.
 * Chaque datagramme contient l'IMEI ; l'accusé reprend Packet ID et AVL Packet ID.
 * Les commandes Codec 12 sont envoyées juste après un accusé, tant que la
 * translation d'adresse (NAT) de l'opérateur est encore ouverte.
 */
function startUdpServer(manager, { host, port }, log = console) {
  const socket = dgram.createSocket('udp4');
  let cmdPacketId = 1;

  socket.on('message', (msg, rinfo) => {
    const ip = `${rinfo.address}:${rinfo.port}`;
    const peer = { address: rinfo.address, port: rinfo.port };
    let parsed;
    try {
      parsed = codec.parseUdpPacket(msg);
    } catch (e) {
      manager.recordFailure({
        transport: 'udp', ...peer, kind: 'udp_invalid',
        message: `${msg.length} octet(s) : ${e.message}`, sample: toHex(msg, 48),
      });
      return;
    }

    const auth = manager.authorize(parsed.imei, 'udp', peer);
    if (auth.error) return; // pas d'accusé : le boîtier réessaiera
    const device = auth.device;

    const link = {
      transport: 'udp',
      ip,
      send: (text) => {
        cmdPacketId = (cmdPacketId + 1) & 0xffff;
        socket.send(codec.buildUdpCommand(text, device.imei, cmdPacketId, 0), rinfo.port, rinfo.address);
        return true;
      },
    };

    if (parsed.packet.kind === 'command') {
      manager.attach(device, link);
      manager.handleCommandResponse(device, parsed.packet);
      return;
    }

    const count = manager.handleAvl(device, parsed.packet, 'udp', ip);
    socket.send(codec.buildUdpAck(parsed.packetId, parsed.avlPacketId, count), rinfo.port, rinfo.address);
    manager.attach(device, link);
    manager.flushCommands(device);
  });

  socket.on('error', (e) => log.error(`[udp] ${e.message}`));
  socket.bind(port, host, () => log.info(`[udp] Écoute Teltonika sur ${host}:${port}`));
  return socket;
}

module.exports = { startUdpServer };
