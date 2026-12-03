'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const net = require('node:net');
const dgram = require('node:dgram');
const { once } = require('node:events');
const codec = require('../src/teltonika/codec');
const { start } = require('../src/index');

const cfg = {
  ...require('../src/config'),
  httpHost: '127.0.0.1', httpPort: 0, httpsHost: '127.0.0.1', httpsPort: 0, trackerHost: '127.0.0.1', tcpPort: 0, udpPort: 0,
  dbPath: ':memory:', adminUsername: 'admin', adminPassword: 'motdepasse-test',
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const quiet = { info() {}, warn() {}, error() {} };

async function waitFor(fn, timeout = 3000) {
  const t0 = Date.now();
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() - t0 > timeout) throw new Error('délai dépassé');
    await sleep(25);
  }
}

const record = (lat, lng, speed) => ({
  timestamp: Date.now(), priority: 0,
  gps: { lat, lng, altitude: 30, angle: 45, satellites: 10, speed },
  eventIoId: 239, generationType: 7,
  io: { 239: { size: 1, value: 1 }, 66: { size: 2, value: 13100 } },
});

test('chaîne complète : API, TCP, UDP, Codec 12, rejets', async (t) => {
  const origLog = console.log;
  console.log = () => {}; console.warn = () => {};
  const app = start(cfg);
  t.after(() => { app.stop(); console.log = origLog; });
  app.manager.log = quiet;
  await Promise.all([
    app.server.listening ? null : once(app.server, 'listening'),
    app.tcp.listening ? null : once(app.tcp, 'listening'),
    once(app.udp, 'listening').catch(() => null),
  ].filter(Boolean));
  await sleep(50);

  const base = `http://127.0.0.1:${app.server.address().port}/api`;
  const tcpPort = app.tcp.address().port;
  const udpPort = app.udp.address().port;

  // Non authentifié
  assert.equal((await fetch(`${base}/devices`)).status, 401);

  // Connexion admin
  let res = await fetch(`${base}/auth/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: 'admin', password: 'motdepasse-test' }) });
  assert.equal(res.status, 200);
  const cookie = res.headers.get('set-cookie').split(';')[0];
  const call = async (path, method = 'GET', body) => {
    const r = await fetch(base + path, { method, headers: { Cookie: cookie, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
    return { status: r.status, data: await r.json() };
  };

  // Création des matériels
  const tcpDev = await call('/devices', 'POST', { name: 'Camion TCP', imei: '356307042441013', transport: 'tcp', codec: '8E' });
  assert.equal(tcpDev.status, 201);
  const udpDev = await call('/devices', 'POST', { name: 'Utilitaire UDP', imei: '352093086403655', transport: 'udp', codec: '8' });
  assert.equal(udpDev.status, 201);
  assert.equal((await call('/devices', 'POST', { name: 'x', imei: '123' })).status, 400);
  assert.equal((await call('/devices', 'POST', { name: 'Doublon', imei: '356307042441013' })).status, 409);

  // Lecteur : utilisateur sans permission (lecture seule), accès à tous les trackers
  assert.equal((await call('/users', 'POST', { username: 'lecteur', password: 'lecteur123', role: 'user', permissions: { all_devices: true } })).status, 201);
  const lr = await fetch(`${base}/auth/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: 'lecteur', password: 'lecteur123' }) });
  const viewerCookie = lr.headers.get('set-cookie').split(';')[0];
  const vr = await fetch(`${base}/devices`, { method: 'POST', headers: { Cookie: viewerCookie, 'Content-Type': 'application/json' }, body: '{}' });
  assert.equal(vr.status, 403);

  // Commande mise en file avant connexion
  const cmd = await call(`/devices/${tcpDev.data.id}/commands`, 'POST', { command: 'getgps' });
  assert.equal(cmd.data.status, 'pending');

  // --- TCP Codec 8E ---
  const sock = net.connect(tcpPort, '127.0.0.1');
  await once(sock, 'connect');
  const chunks = [];
  sock.on('data', (c) => chunks.push(c));
  const received = () => Buffer.concat(chunks);
  sock.write(codec.buildImeiPacket('356307042441013'));
  await waitFor(() => received().length >= 1);
  assert.equal(received()[0], 0x01);

  // Précédée de « pings » 0xFF, comme le font les boîtiers en attente
  sock.write(Buffer.concat([Buffer.from([0xff, 0xff]), codec.wrapTcp(codec.buildAvlDataField(codec.CODEC.C8E, [record(48.85, 2.35, 40), record(48.86, 2.36, 50)]))]));
  // Attendu : la commande en attente (Codec 12) puis/ou l'ack
  await waitFor(() => {
    const b = received().subarray(1);
    return b.length >= 4 + 8 && b.includes(Buffer.from('getgps'));
  });
  // La commande en attente part dès l'identification, puis vient l'ack AVL
  const after = received().subarray(1);
  const cmdFrame = codec.tryParseTcpFrame(after);
  assert.equal(cmdFrame.packet.kind, 'command');
  assert.equal(cmdFrame.packet.messages[0].text, 'getgps');
  await waitFor(() => received().length >= 1 + cmdFrame.consumed + 4);
  assert.equal(received().readUInt32BE(1 + cmdFrame.consumed), 2, 'ack de 2 enregistrements');

  // Réponse du boîtier
  // Réponse précédée de 5 pings 0xFF (cas réel observé sur un FMM920), envoyés séparément
  sock.write(Buffer.from([0xff, 0xff, 0xff]));
  await sleep(20);
  sock.write(Buffer.concat([Buffer.from([0xff, 0xff]), codec.wrapTcp(codec.buildCodec12Body('GPS:1 Sat:10 Lat:48.86 Long:2.36', 0x06))]));
  await waitFor(async () => (await call(`/devices/${tcpDev.data.id}/commands`)).data[0].status === 'answered');
  const cmds = (await call(`/devices/${tcpDev.data.id}/commands`)).data;
  assert.match(cmds[0].response, /^GPS:1/);

  let dev = (await call(`/devices/${tcpDev.data.id}`)).data;
  assert.equal(dev.position.lat, 48.86);
  assert.equal(dev.position.speed, 50);
  assert.equal(dev.connected, true);
  assert.equal(dev.lastCodec, '8E');
  assert.equal(dev.codecMismatch, false);
  assert.equal(dev.io.find((i) => i.id === 66).display, '13.1 V');

  const hist = (await call(`/devices/${tcpDev.data.id}/positions?from=0`)).data;
  assert.equal(hist.count, 2);

  // CSV
  const csv = await fetch(`${base}/devices/${tcpDev.data.id}/positions.csv?from=0`, { headers: { Cookie: cookie } });
  assert.match(await csv.text(), /date_utc;latitude/);

  sock.end();

  // --- Rejet : matériel UDP qui tente le TCP ---
  const bad = net.connect(tcpPort, '127.0.0.1');
  await once(bad, 'connect');
  bad.write(codec.buildImeiPacket('352093086403655'));
  const [rej] = await once(bad, 'data');
  assert.equal(rej[0], 0x00);
  bad.destroy();

  // --- IMEI inconnu ---
  const unk = net.connect(tcpPort, '127.0.0.1');
  await once(unk, 'connect');
  unk.write(codec.buildImeiPacket('111111111111111'));
  const [rej2] = await once(unk, 'data');
  assert.equal(rej2[0], 0x00);
  unk.destroy();

  // --- Connexions sans IMEI : vide (x2, regroupées), TLS, HTTP ---
  const rawTcp = async (data) => {
    const s = net.connect(tcpPort, '127.0.0.1');
    const closed = once(s, 'close'); // le serveur peut fermer en premier
    s.on('error', () => {});
    await once(s, 'connect');
    if (data) s.write(data);
    await sleep(50);
    s.end();
    await closed;
  };
  await rawTcp(null);
  await rawTcp(null);
  await rawTcp(Buffer.from('16030100a5010000a10303', 'hex'));
  await rawTcp('GET / HTTP/1.1\r\nHost: x\r\n\r\n');

  // --- Datagramme UDP invalide ---
  const junk = dgram.createSocket('udp4');
  junk.send(Buffer.from('hello'), udpPort, '127.0.0.1');
  await sleep(100);
  junk.close();

  const failures = await waitFor(async () => {
    const r = (await call('/connection-failures?hours=0')).data;
    return r.items.length >= 6 ? r : null;
  });
  const byKind = (k) => failures.items.filter((f) => f.kind === k);
  assert.equal(byKind('empty').length, 1, 'connexions vides regroupées sur une ligne');
  assert.equal(byKind('empty')[0].attempts, 2);
  assert.equal(byKind('tls').length, 1);
  assert.match(byKind('tls')[0].sample, /^16 03 01/);
  assert.match(byKind('http')[0].message, /GET \/ HTTP\/1\.1/);
  assert.equal(byKind('udp_invalid').length, 1);
  assert.ok(byKind('unknown_imei').find((f) => f.imei === '111111111111111'));
  assert.ok(byKind('transport_mismatch').find((f) => f.imei === '352093086403655' && /TCP refusé/.test(f.message)));
  assert.equal(failures.summary.find((x) => x.kind === 'empty').attempts, 2);

  // Filtre par type
  const onlyTls = (await call('/connection-failures?hours=0&kind=tls')).data;
  assert.deepEqual(onlyTls.items.map((f) => f.kind), ['tls']);
  assert.equal((await call('/connection-failures?kind=nimporte')).status, 400);

  // Lecteur : pas d'accès au journal
  const vf = await fetch(`${base}/connection-failures`, { headers: { Cookie: viewerCookie } });
  assert.equal(vf.status, 403);

  // Enregistrer l'IMEI inconnu retire son refus du journal
  await call('/devices', 'POST', { name: 'Nouveau', imei: '111111111111111' });
  const afterAdd = (await call('/connection-failures?hours=0&kind=unknown_imei')).data;
  assert.equal(afterAdd.items.find((f) => f.imei === '111111111111111'), undefined);

  // Suppression d'une entrée puis effacement par type
  assert.equal((await call(`/connection-failures/${byKind('http')[0].id}`, 'DELETE')).status, 200);
  assert.equal((await call('/connection-failures?kind=empty', 'DELETE')).data.deleted, 1);

  // --- UDP Codec 8 (exemple officiel) + commande ---
  await call(`/devices/${udpDev.data.id}/commands`, 'POST', { command: 'getver' });
  const u = dgram.createSocket('udp4');
  t.after(() => u.close());
  const msgs = [];
  u.on('message', (m) => msgs.push(m));
  const official = Buffer.from('003DCAFE0105000F33353230393330383634303336353508010000016B4F815B30010000000000000000000000000000000103021503010101425DBC000001', 'hex');
  u.send(official, udpPort, '127.0.0.1');
  await waitFor(() => msgs.length >= 2);
  assert.equal(msgs[0].toString('hex').toUpperCase(), '0005CAFE010501');
  const cmdPkt = codec.parseUdpPacket(msgs[1]);
  assert.equal(cmdPkt.packet.messages[0].text, 'getver');
  u.send(codec.wrapUdp(codec.buildCodec12Body('Ver:03.27', 0x06), '352093086403655', 1, 1), udpPort, '127.0.0.1');
  await waitFor(async () => (await call(`/devices/${udpDev.data.id}/commands`)).data[0].status === 'answered');

  dev = (await call(`/devices/${udpDev.data.id}`)).data;
  assert.equal(dev.lastTransport, 'udp');
  assert.equal(dev.position, null, 'position (0,0) non valide ignorée');
  assert.ok(dev.online);
});
