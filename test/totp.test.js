'use strict';

/**
 * TOTP (src/totp.js) : vecteurs officiels RFC 6238 (annexe B) et RFC 4226 (annexe D), base32 (RFC 4648),
 * fenêtre de tolérance ±1 pas, refus de la réutilisation d'un pas déjà accepté.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  base32Encode, base32Decode, generateSecret, hotp, totp, timeStep, verifyTotp, otpauthUrl,
} = require('../src/totp');

const SHA1_KEY = Buffer.from('12345678901234567890');

test('RFC 6238 : vecteurs SHA-1, SHA-256 et SHA-512 (8 chiffres)', () => {
  const vectors = [
    [59, '94287082', '46119246', '90693936'],
    [1111111109, '07081804', '68084774', '25091201'],
    [1111111111, '14050471', '67062674', '99943326'],
    [1234567890, '89005924', '91819424', '93441116'],
    [2000000000, '69279037', '90698825', '38618901'],
    [20000000000, '65353130', '77737706', '47863826'],
  ];
  const keys = {
    sha1: SHA1_KEY,
    sha256: Buffer.from('12345678901234567890123456789012'),
    sha512: Buffer.from('1234567890123456789012345678901234567890123456789012345678901234'),
  };
  for (const [seconds, sha1, sha256, sha512] of vectors) {
    const time = seconds * 1000;
    assert.equal(totp(keys.sha1, { time, digits: 8 }), sha1, `SHA-1 T=${seconds}`);
    assert.equal(totp(keys.sha256, { time, digits: 8, algorithm: 'sha256' }), sha256, `SHA-256 T=${seconds}`);
    assert.equal(totp(keys.sha512, { time, digits: 8, algorithm: 'sha512' }), sha512, `SHA-512 T=${seconds}`);
  }
  // Même secret donné en base32 (forme stockée), 6 chiffres = 6 derniers chiffres
  const b32 = base32Encode(SHA1_KEY);
  assert.equal(b32, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  assert.equal(totp(b32, { time: 59000 }), '287082');
  assert.equal(totp(b32, { time: 1111111109000 }), '081804');
});

test('RFC 4226 : vecteurs HOTP', () => {
  const expected = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
  expected.forEach((code, counter) => assert.equal(hotp(SHA1_KEY, counter), code, `compteur ${counter}`));
});

test('base32 (RFC 4648) : encodage, décodage, tolérance de saisie', () => {
  const cases = [['', ''], ['f', 'MY'], ['fo', 'MZXQ'], ['foo', 'MZXW6'], ['foob', 'MZXW6YQ'], ['fooba', 'MZXW6YTB'], ['foobar', 'MZXW6YTBOI']];
  for (const [plain, enc] of cases) {
    assert.equal(base32Encode(Buffer.from(plain)), enc);
    assert.equal(base32Decode(enc).toString(), plain);
  }
  assert.equal(base32Decode('mzxw 6ytb-oi======').toString(), 'foobar', 'minuscules, espaces, tirets, remplissage');
  assert.throws(() => base32Decode('MZ1W'), /invalide/);
  const secret = generateSecret();
  assert.match(secret, /^[A-Z2-7]{32}$/, '20 octets = 32 caractères base32');
  assert.equal(base32Decode(secret).length, 20);
  assert.notEqual(generateSecret(), secret);
});

test('vérification : fenêtre ±1 pas, format, rejeu refusé', () => {
  const secret = generateSecret();
  const time = 1_700_000_000_000;
  const now = timeStep(time);
  const at = (delta) => totp(secret, { step: now + delta });

  assert.equal(verifyTotp(secret, at(0), { time }), now);
  assert.equal(verifyTotp(secret, at(-1), { time }), now - 1, 'code précédent toléré (horloge en retard)');
  assert.equal(verifyTotp(secret, at(1), { time }), now + 1, 'code suivant toléré (horloge en avance)');
  assert.equal(verifyTotp(secret, at(-2), { time }), null, 'hors fenêtre');
  assert.equal(verifyTotp(secret, at(2), { time }), null, 'hors fenêtre');
  assert.equal(verifyTotp(secret, ` ${at(0).slice(0, 3)} ${at(0).slice(3)} `, { time }), now, 'espaces ignorés');
  for (const bad of ['', '12345', '1234567', 'abcdef', null, undefined]) assert.equal(verifyTotp(secret, bad, { time }), null);
  assert.equal(verifyTotp('', at(0), { time }), null, 'secret vide');
  assert.equal(verifyTotp('!!!', at(0), { time }), null, 'secret invalide');

  // Anti-rejeu : le pas accepté (lastStep) et les précédents sont refusés
  assert.equal(verifyTotp(secret, at(0), { time, lastStep: now }), null, 'même code réutilisé');
  assert.equal(verifyTotp(secret, at(-1), { time, lastStep: now }), null, 'code plus ancien');
  assert.equal(verifyTotp(secret, at(1), { time, lastStep: now }), now + 1, 'code suivant accepté');
  assert.equal(verifyTotp(secret, at(0), { time, lastStep: now - 1 }), now);
});

test('URL otpauth:// pour le QR code', () => {
  const url = otpauthUrl({ secret: 'JBSWY3DPEHPK3PXP', account: 'jean.dupont@exemple.fr' });
  assert.equal(url, 'otpauth://totp/MAirTrack:jean.dupont%40exemple.fr?secret=JBSWY3DPEHPK3PXP&issuer=MAirTrack&algorithm=SHA1&digits=6&period=30');
  assert.equal(otpauthUrl({ secret: 'ABC', account: 'admin' }),
    'otpauth://totp/MAirTrack:admin?secret=ABC&issuer=MAirTrack&algorithm=SHA1&digits=6&period=30');
});
