'use strict';

const net = require('node:net');
const codec = require('./codec');
const { classifyTcpGarbage, toHex } = require('../failureLog');

// Délai maximal pour recevoir l'IMEI après l'ouverture de la connexion
const IDENTIFICATION_TIMEOUT_MS = 30 * 1000;

/**
 * Serveur TCP Teltonika.
 * Séquence : IMEI -> 0x01/0x00 -> trames AVL (ack = nb d'enregistrements)
 * Les commandes Codec 12 sont envoyées sur la même connexion.
 * Chaque échec (connexion vide, TLS, HTTP, IMEI refusé, CRC…) est journalisé.
 */
function startTcpServer(manager, { host, port }, log = console) {
  const sockets = new Set();

  const server = net.createServer((socket) => {
    sockets.add(socket);
    const peer = { address: socket.remoteAddress, port: socket.remotePort };
    const ip = `${peer.address}:${peer.port}`;
    let buffer = Buffer.alloc(0);
    let firstBytes = Buffer.alloc(0);
    let reported = false; // échec déjà journalisé pour cette connexion
    let refused = false;
    let device = null;
    let link = null;

    const fail = (entry) => {
      reported = true;
      manager.recordFailure({ transport: 'tcp', ...peer, imei: device ? device.imei : '', ...entry });
    };

    socket.setNoDelay(true);
    socket.setTimeout(manager.config.tcpIdleTimeoutSeconds * 1000);
    const identTimer = setTimeout(() => {
      if (device || socket.destroyed) return;
      fail(classifyTcpGarbage(firstBytes, { timedOut: true }));
      socket.destroy();
    }, IDENTIFICATION_TIMEOUT_MS);

    socket.on('data', (chunk) => {
      if (refused) return;
      if (!device && firstBytes.length < 64) firstBytes = Buffer.concat([firstBytes, chunk]).subarray(0, 64);
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length > 2 * 1024 * 1024) {
        fail({ kind: 'decode_error', message: 'plus de 2 Mo reçus sans trame complète, connexion fermée' });
        socket.destroy();
        return;
      }

      try {
        // 1) Identification par IMEI
        if (!device) {
          const imeiPkt = codec.tryParseImeiPacket(buffer);
          if (!imeiPkt) return;
          buffer = buffer.subarray(imeiPkt.consumed);
          const auth = manager.authorize(imeiPkt.imei, 'tcp', peer);
          if (auth.error) {
            reported = true; // journalisé par authorize()
            refused = true;
            socket.end(Buffer.from([0x00]));
            return;
          }
          clearTimeout(identTimer);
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
          // Octets 0xFF entre les trames : « ping » du boîtier pour garder la liaison ouverte.
          // Une trame commence toujours par le préambule 0x00000000, ils ne peuvent donc pas en faire partie.
          let pings = 0;
          while (pings < buffer.length && buffer[pings] === 0xff) pings++;
          if (pings) buffer = buffer.subarray(pings);

          const frame = codec.tryParseTcpFrame(buffer);
          if (!frame) break;
          const raw = buffer.subarray(0, frame.consumed);
          buffer = buffer.subarray(frame.consumed);

          if (!frame.crcOk) {
            fail({ kind: 'crc', message: 'CRC invalide, trame ignorée (le boîtier la renverra)', sample: toHex(raw, 48) });
            continue;
          }
          if (frame.error) {
            fail({ kind: 'decode_error', message: frame.error.message, sample: toHex(raw, 48) });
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
        if (!(e instanceof codec.ProtocolError)) {
          log.error(`[tcp] ${ip} : ${e.stack}`);
          socket.destroy();
          return;
        }
        if (!device) fail(classifyTcpGarbage(firstBytes));
        else fail({ kind: 'decode_error', message: `${e.message}, connexion fermée`, sample: toHex(buffer, 48) });
        socket.destroy();
      }
    });

    socket.on('timeout', () => {
      if (device) log.info(`[tcp] ${device.imei} : inactif depuis ${manager.config.tcpIdleTimeoutSeconds} s, connexion fermée`);
      socket.destroy();
    });
    socket.on('error', (e) => {
      if (e.code !== 'ECONNRESET') log.warn(`[tcp] ${ip} : ${e.message}`);
    });
    socket.on('close', () => {
      clearTimeout(identTimer);
      sockets.delete(socket);
      if (device) {
        manager.detach(device.imei, link);
        log.info(`[tcp] ${device.imei} déconnecté`);
      } else if (!reported) {
        fail(classifyTcpGarbage(firstBytes));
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
