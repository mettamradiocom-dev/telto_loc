'use strict';

const net = require('node:net');
const codec = require('./codec');

/**
 * Serveur TCP Teltonika.
 * Séquence : IMEI -> 0x01/0x00 -> trames AVL (ack = nb d'enregistrements)
 * Les commandes Codec 12 sont envoyées sur la même connexion.
 */
function startTcpServer(manager, { host, port }, log = console) {
  const sockets = new Set();
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    const ip = `${socket.remoteAddress}:${socket.remotePort}`;
    let buffer = Buffer.alloc(0);
    let device = null;
    let link = null;

    socket.setTimeout(manager.config.tcpIdleTimeoutSeconds * 1000);
    socket.setNoDelay(true);

    const close = (why) => {
      if (why) log.warn(`[tcp] ${device ? device.imei : ip} : ${why}`);
      socket.destroy();
    };

    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length > 2 * 1024 * 1024) return close('tampon trop volumineux');

      try {
        // 1) Identification par IMEI
        if (!device) {
          const imeiPkt = codec.tryParseImeiPacket(buffer);
          if (!imeiPkt) return;
          buffer = buffer.subarray(imeiPkt.consumed);
          const auth = manager.authorize(imeiPkt.imei, 'tcp', ip);
          if (auth.error) {
            socket.end(Buffer.from([0x00]));
            return;
          }
          device = auth.device;
          link = {
            transport: 'tcp',
            ip,
            send: (text) => {
              if (socket.destroyed) return false;
              socket.write(codec.buildTcpCommand(text));
              return true;
            },
          };
          socket.write(Buffer.from([0x01]));
          manager.attach(device, link);
          log.info(`[tcp] ${device.imei} (${device.name}) connecté depuis ${ip}`);
          manager.flushCommands(device);
        }

        // 2) Trames de données
        for (;;) {
          const frame = codec.tryParseTcpFrame(buffer);
          if (!frame) break;
          buffer = buffer.subarray(frame.consumed);

          if (!frame.crcOk) {
            log.warn(`[tcp] ${device.imei} : CRC invalide, trame ignorée (le boîtier la renverra)`);
            continue;
          }
          if (frame.error) {
            log.warn(`[tcp] ${device.imei} : ${frame.error.message}`);
            continue;
          }
          const pkt = frame.packet;
          if (pkt.kind === 'command') {
            manager.handleCommandResponse(device, pkt);
          } else {
            const count = manager.handleAvl(device, pkt, 'tcp', ip);
            socket.write(codec.buildTcpAck(count));
            manager.flushCommands(device);
          }
        }
      } catch (e) {
        close(e instanceof codec.ProtocolError ? `erreur protocole : ${e.message}` : `erreur : ${e.stack}`);
      }
    });

    socket.on('timeout', () => close('inactivité'));
    socket.on('error', (e) => log.warn(`[tcp] ${ip} : ${e.message}`));
    socket.on('close', () => {
      if (device) {
        manager.detach(device.imei, link);
        log.info(`[tcp] ${device.imei} déconnecté`);
      }
    });
  });

  server.closeAll = () => {
    for (const s of sockets) s.destroy();
    server.close();
  };
  server.on('error', (e) => log.error(`[tcp] ${e.message}`));
  server.listen(port, host, () => log.info(`[tcp] Écoute Teltonika sur ${host}:${port}`));
  return server;
}

module.exports = { startTcpServer };
