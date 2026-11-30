'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const codec = require('../src/teltonika/codec');

const hex = (s) => Buffer.from(s.replace(/\s+/g, ''), 'hex');

// Trames d'exemple issues de la documentation officielle Teltonika.

test('Codec 8 TCP : décodage complet + CRC', () => {
  const frame = hex('000000000000003608010000016B40D8EA30010000000000000000000000000000000105021503010101425E0F01F10000601A014E0000000000000000010000C7CF');
  const res = codec.tryParseTcpFrame(frame);
  assert.equal(res.crcOk, true);
  assert.equal(res.consumed, frame.length);
  assert.equal(res.packet.codec, '8');
  assert.equal(res.packet.records.length, 1);
  const rec = res.packet.records[0];
  assert.equal(rec.timestamp, 1560161086000);
  assert.equal(rec.priority, 1);
  assert.equal(rec.eventIoId, 1);
  assert.deepEqual(rec.io[21], { size: 1, value: 3 });
  assert.deepEqual(rec.io[1], { size: 1, value: 1 });
  assert.deepEqual(rec.io[66], { size: 2, value: 0x5e0f });
  assert.deepEqual(rec.io[241], { size: 4, value: 0x601a });
  assert.deepEqual(rec.io[78], { size: 8, value: 0 });
});

test('Codec 8 Extended TCP', () => {
  const frame = hex('000000000000004A8E010000016B412CEE000100000000000000000000000000000000010005000100010100010011001D00010010015E2C880002000B000000003544C87A000E000000001DD7E06A00000100002994');
  const res = codec.tryParseTcpFrame(frame);
  assert.equal(res.crcOk, true);
  assert.equal(res.packet.codec, '8E');
  const rec = res.packet.records[0];
  assert.equal(rec.eventIoId, 1);
  assert.deepEqual(rec.io[1], { size: 1, value: 1 });
  assert.deepEqual(rec.io[17], { size: 2, value: 0x1d });
  assert.deepEqual(rec.io[16], { size: 4, value: 0x015e2c88 });
  assert.deepEqual(rec.io[11], { size: 8, value: 0x3544c87a });
  assert.deepEqual(rec.io[14], { size: 8, value: 0x1dd7e06a });
});

test('Codec 16 TCP (2 enregistrements, Generation Type)', () => {
  const frame = hex('000000000000005F10020000016BDBC7833000000000000000000000000000000000000B05040200010000030002000B00270042563A00000000016BDBC7871800000000000000000000000000000000000B05040200010000030002000B00260042563A00000200005FB3');
  const res = codec.tryParseTcpFrame(frame);
  assert.equal(res.crcOk, true);
  assert.equal(res.packet.codec, '16');
  assert.equal(res.packet.records.length, 2);
  const rec = res.packet.records[0];
  assert.equal(rec.eventIoId, 11);
  assert.equal(rec.generationType, 5);
  assert.equal(rec.generationTypeLabel, 'On Change');
  assert.deepEqual(rec.io[66], { size: 2, value: 0x563a });
});

test('Codec 12 : construction de commande getinfo', () => {
  assert.equal(
    codec.buildTcpCommand('getinfo').toString('hex').toUpperCase(),
    '000000000000000F0C010500000007676574696E666F0100004312',
  );
});

test('Codec 12 : décodage de réponse', () => {
  const frame = hex('00000000000000900C010600000088494E493A323031392F372F323220373A3232205254433A323031392F372F323220373A3533205253543A32204552523A312053523A302042523A302043463A302046473A3020464C3A302054553A302F302055543A3020534D533A30204E4F4750533A303A3330204750533A31205341543A302052533A332052463A36352053463A31204D443A30010000C78F');
  const res = codec.tryParseTcpFrame(frame);
  assert.equal(res.crcOk, true);
  assert.equal(res.packet.kind, 'command');
  assert.equal(res.packet.messages[0].type, 6);
  assert.match(res.packet.messages[0].text, /^INI:2019\/7\/22 7:22 RTC/);
});

test('Codec 8 UDP + accusé de réception', () => {
  const dgram = hex('003DCAFE0105000F33353230393330383634303336353508010000016B4F815B30010000000000000000000000000000000103021503010101425DBC000001');
  const res = codec.parseUdpPacket(dgram);
  assert.equal(res.imei, '352093086403655');
  assert.equal(res.packetId, 0xcafe);
  assert.equal(res.avlPacketId, 0x05);
  assert.equal(res.packet.codec, '8');
  assert.equal(res.packet.records.length, 1);
  assert.equal(
    codec.buildUdpAck(res.packetId, res.avlPacketId, 1).toString('hex').toUpperCase(),
    '0005CAFE010501',
  );
});

test('CRC invalide détecté', () => {
  const frame = hex('000000000000003608010000016B40D8EA30010000000000000000000000000000000105021503010101425E0F01F10000601A014E0000000000000000010000C7CE');
  assert.equal(codec.tryParseTcpFrame(frame).crcOk, false);
});

test('Trame incomplète => null (attente de la suite)', () => {
  const frame = hex('000000000000003608010000016B40D8EA30');
  assert.equal(codec.tryParseTcpFrame(frame), null);
});

test('Aller-retour encodeur/décodeur pour 8, 8E et 16', () => {
  const rec = {
    timestamp: Date.UTC(2026, 10, 30, 12, 0, 0),
    priority: 0,
    gps: { lat: 48.8583701, lng: 2.2944813, altitude: 35, angle: 90, satellites: 9, speed: 42 },
    eventIoId: 239,
    generationType: 7,
    io: { 239: { size: 1, value: 1 }, 66: { size: 2, value: 12850 }, 199: { size: 4, value: 1234 }, 16: { size: 8, value: 987654 } },
  };
  for (const c of [codec.CODEC.C8, codec.CODEC.C8E, codec.CODEC.C16]) {
    const frame = codec.wrapTcp(codec.buildAvlDataField(c, [rec]));
    const res = codec.tryParseTcpFrame(frame);
    assert.equal(res.crcOk, true);
    const out = res.packet.records[0];
    assert.equal(out.gps.lat, rec.gps.lat);
    assert.equal(out.gps.lng, rec.gps.lng);
    assert.equal(out.gps.speed, 42);
    assert.deepEqual(out.io[66], rec.io[66]);
    assert.deepEqual(out.io[16], rec.io[16]);
  }
});
