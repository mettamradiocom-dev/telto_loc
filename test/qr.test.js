'use strict';

// Tests du générateur de QR code (public/js/qr.js).
// Le test relit chaque matrice avec un lecteur écrit ici, indépendamment du générateur :
// motifs fixes, informations de format et de version (BCH), démasquage, lecture en zigzag,
// désentrelacement, contrôle Reed-Solomon (syndromes nuls) puis décodage du mode octet.
// Les empreintes SHA-256 de référence correspondent à des matrices validées par décodage réel
// (zxing-cpp sur rendu PNG du SVG) et identiques bit à bit à la bibliothèque Python « qrcode ».

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const QR = require('../public/js/qr.js');

const OTP = 'otpauth://totp/MAirTrack:jean.dupont?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=MAirTrack&algorithm=SHA1&digits=6&period=30';
const LONG = 'otpauth://totp/MAirTrack:' + 'x'.repeat(200) + '?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=MAirTrack&algorithm=SHA1&digits=6&period=30';

// --- Données de la norme (ISO/IEC 18004, annexe E et tableau 9), pour les versions testées ---

const ALIGN = {
  1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42],
  10: [6, 28, 50], 11: [6, 30, 54], 13: [6, 34, 62], 16: [6, 26, 50, 74], 19: [6, 30, 58, 86],
  20: [6, 34, 62, 90], 39: [6, 26, 54, 82, 110, 138, 166], 40: [6, 30, 58, 86, 114, 142, 170],
};
// [nombre de blocs, octets de correction par bloc]
const BLOCKS = {
  '1-L': [1, 7], '1-M': [1, 10], '1-Q': [1, 13], '1-H': [1, 17], '2-L': [1, 10], '2-M': [1, 16],
  '3-M': [1, 26], '4-H': [4, 16], '5-L': [1, 26], '5-Q': [4, 18], '5-H': [4, 22], '6-L': [2, 18],
  '7-M': [4, 18], '8-M': [4, 22], '10-Q': [8, 24], '11-L': [4, 20], '13-M': [9, 22], '16-Q': [17, 24],
  '19-H': [25, 26], '20-H': [25, 28], '39-H': [77, 30], '40-L': [25, 30],
};
const ECC_FROM_BITS = { 1: 'L', 0: 'M', 3: 'Q', 2: 'H' };

// --- Lecteur indépendant ---

function bchRemainder(value, dataBits, poly, polyDegree) {
  let rem = value << polyDegree;
  for (let i = dataBits + polyDegree - 1; i >= polyDegree; i--) {
    if ((rem >>> i) & 1) rem ^= poly << (i - polyDegree);
  }
  return rem;
}
const formatCodeword = (data5) => ((data5 << 10) | bchRemainder(data5, 5, 0x537, 10)) ^ 0x5412;
const versionCodeword = (ver) => (ver << 12) | bchRemainder(ver, 6, 0x1f25, 12);

// GF(256) par multiplication « paysanne » (sans tables, différent du générateur).
function gfMul(a, b) {
  let r = 0;
  while (b) {
    if (b & 1) r ^= a;
    a <<= 1;
    if (a & 0x100) a ^= 0x11d;
    b >>= 1;
  }
  return r;
}

const MASK_FN = [
  (r, c) => (r + c) % 2 === 0,
  (r) => r % 2 === 0,
  (r, c) => c % 3 === 0,
  (r, c) => (r + c) % 3 === 0,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
  (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
  (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
  (r, c) => (((r * c) % 3) + ((r + c) % 2)) % 2 === 0,
];

function readFormat(m) {
  const n = m.length;
  const bit = (r, c) => (m[r][c] ? 1 : 0);
  let a = 0, b = 0;
  // Copie 1 (bit de poids fort en premier) : ligne 8 colonnes 0-5,7,8 puis colonne 8 lignes 7,5..0.
  for (const c of [0, 1, 2, 3, 4, 5, 7, 8]) a = (a << 1) | bit(8, c);
  for (const r of [7, 5, 4, 3, 2, 1, 0]) a = (a << 1) | bit(r, 8);
  // Copie 2 : colonne 8 lignes n-1..n-7, puis ligne 8 colonnes n-8..n-1.
  for (let r = n - 1; r >= n - 7; r--) b = (b << 1) | bit(r, 8);
  for (let c = n - 8; c < n; c++) b = (b << 1) | bit(8, c);
  return [a, b];
}

function readVersion(m) {
  const n = m.length;
  let a = 0, b = 0;
  for (let i = 17; i >= 0; i--) {
    const r = Math.floor(i / 3), c = n - 11 + (i % 3);
    a = (a << 1) | (m[r][c] ? 1 : 0); // bloc en haut à droite
    b = (b << 1) | (m[c][r] ? 1 : 0); // bloc en bas à gauche (transposé)
  }
  return [a, b];
}

function functionMask(ver) {
  const n = ver * 4 + 17;
  const f = Array.from({ length: n }, () => new Array(n).fill(false));
  const fill = (r0, c0, h, w) => {
    for (let r = r0; r < r0 + h; r++) for (let c = c0; c < c0 + w; c++) f[r][c] = true;
  };
  fill(0, 0, 9, 9); // repérage + séparateur + format
  fill(0, n - 8, 9, 8);
  fill(n - 8, 0, 8, 9);
  fill(6, 0, 1, n); // synchronisation
  fill(0, 6, n, 1);
  const pos = ALIGN[ver];
  for (const r of pos) {
    for (const c of pos) {
      if ((r < 9 && c < 9) || (r < 9 && c > n - 9) || (r > n - 9 && c < 9)) continue;
      fill(r - 2, c - 2, 5, 5);
    }
  }
  if (ver >= 7) {
    fill(0, n - 11, 6, 3);
    fill(n - 11, 0, 3, 6);
  }
  return f;
}

function decodeMatrix(m) {
  const n = m.length;
  const ver = (n - 17) / 4;
  assert.ok(Number.isInteger(ver) && ver >= 1 && ver <= 40, 'taille invalide');
  const [fa, fb] = readFormat(m);
  assert.equal(fa, fb, 'les deux copies du format diffèrent');
  const data5 = [...Array(32).keys()].find((d) => formatCodeword(d) === fa);
  assert.notEqual(data5, undefined, 'format non conforme au code BCH');
  const ecc = ECC_FROM_BITS[data5 >> 3];
  const mask = data5 & 7;
  if (ver >= 7) {
    const [va, vb] = readVersion(m);
    assert.equal(va, vb, 'les deux copies de la version diffèrent');
    assert.equal(va, versionCodeword(ver), 'version non conforme au code BCH');
  }
  // Lecture en zigzag des modules de données, démasqués.
  const fn = functionMask(ver);
  const bits = [];
  for (let right = n - 1, up = true; right >= 1; right -= 2, up = !up) {
    if (right === 6) right = 5;
    for (let k = 0; k < n; k++) {
      const r = up ? n - 1 - k : k;
      for (const c of [right, right - 1]) {
        if (!fn[r][c]) bits.push(m[r][c] !== MASK_FN[mask](r, c) ? 1 : 0);
      }
    }
  }
  const total = Math.floor(bits.length / 8);
  const cw = [];
  for (let i = 0; i < total; i++) {
    let v = 0;
    for (let j = 0; j < 8; j++) v = (v << 1) | bits[i * 8 + j];
    cw.push(v);
  }
  // Désentrelacement : blocs courts puis longs (un octet de données de plus).
  const [nb, eccLen] = BLOCKS[ver + '-' + ecc];
  const shortTotal = Math.floor(total / nb);
  const numShort = nb - (total % nb);
  const blocks = Array.from({ length: nb }, () => []);
  let p = 0;
  for (let i = 0; i < shortTotal - eccLen; i++) for (let b = 0; b < nb; b++) blocks[b].push(cw[p++]);
  for (let b = numShort; b < nb; b++) blocks[b].push(cw[p++]);
  const dataLens = blocks.map((bl) => bl.length);
  for (let i = 0; i < eccLen; i++) for (let b = 0; b < nb; b++) blocks[b].push(cw[p++]);
  assert.equal(p, total);
  // Contrôle Reed-Solomon : c(α^k) = 0 pour k = 0..eccLen-1.
  for (const bl of blocks) {
    let alpha = 1;
    for (let k = 0; k < eccLen; k++) {
      let s = 0;
      for (const v of bl) s = gfMul(s, alpha) ^ v;
      assert.equal(s, 0, 'syndrome Reed-Solomon non nul');
      alpha = gfMul(alpha, 2);
    }
  }
  const data = blocks.flatMap((bl, b) => bl.slice(0, dataLens[b]));
  // Analyse du flux : mode octet, compteur, données, terminateur et bourrage.
  const dbits = data.flatMap((v) => [7, 6, 5, 4, 3, 2, 1, 0].map((i) => (v >> i) & 1));
  let q = 0;
  const take = (len) => { let v = 0; for (let i = 0; i < len; i++) v = (v << 1) | dbits[q++]; return v; };
  assert.equal(take(4), 0b0100, 'mode octet attendu');
  const count = take(ver <= 9 ? 8 : 16);
  const bytes = [];
  for (let i = 0; i < count; i++) bytes.push(take(8));
  while (q < dbits.length && q % 8 !== 0) assert.equal(take(1), 0, 'bits de remplissage non nuls');
  for (let pad = 0xec; q < dbits.length; pad ^= 0xec ^ 0x11) assert.equal(take(8), pad, 'octet de bourrage');
  return { ver, ecc, mask, text: Buffer.from(bytes).toString('utf8'), bytes };
}

const sha = (modules) => crypto.createHash('sha256')
  .update(modules.map((row) => row.map((v) => (v ? '1' : '0')).join('')).join('\n')).digest('hex');

// --- Tests ---

test('QR : API exposée et valeurs par défaut', () => {
  assert.equal(typeof QR.encode, 'function');
  assert.equal(typeof QR.toSvg, 'function');
  const r = QR.encode('test');
  assert.equal(r.ecc, 'M');
  assert.equal(r.size, 21);
  assert.equal(r.modules.length, 21);
  assert.ok(r.modules.every((row) => row.length === 21 && row.every((v) => typeof v === 'boolean')));
  assert.throws(() => QR.encode('x', { ecc: 'Z' }));
});

test('QR : codes BCH de référence (tableaux C.1 et D.1 de la norme)', () => {
  assert.equal(formatCodeword(0b01000), 0x77c4); // L, masque 0
  assert.equal(formatCodeword(0b00000), 0x5412); // M, masque 0
  assert.equal(formatCodeword(0b11000), 0x355f); // Q, masque 0
  assert.equal(formatCodeword(0b10000), 0x1689); // H, masque 0
  assert.equal(versionCodeword(7), 0x07c94);
  assert.equal(versionCodeword(40), 0x28c69);
});

test('QR : motifs de repérage, synchronisation, alignement et module noir', () => {
  for (const [text, opts] of [['a', { ecc: 'L' }], [OTP, {}], ['V7', { minVersion: 7 }], ['V40', { ecc: 'L', minVersion: 40 }]]) {
    const { size, modules: m, version } = QR.encode(text, opts);
    assert.equal(size, version * 4 + 17);
    for (const [r0, c0] of [[0, 0], [0, size - 7], [size - 7, 0]]) {
      for (let r = -1; r <= 7; r++) {
        for (let c = -1; c <= 7; c++) {
          const rr = r0 + r, cc = c0 + c;
          if (rr < 0 || cc < 0 || rr >= size || cc >= size) continue;
          const d = Math.max(Math.abs(r - 3), Math.abs(c - 3));
          assert.equal(m[rr][cc], d !== 2 && d !== 4, `repérage (${rr},${cc}) v${version}`);
        }
      }
    }
    for (let i = 8; i < size - 8; i++) {
      assert.equal(m[6][i], i % 2 === 0, 'synchronisation horizontale');
      assert.equal(m[i][6], i % 2 === 0, 'synchronisation verticale');
    }
    assert.equal(m[size - 8][8], true, 'module noir');
    const pos = ALIGN[version];
    for (const r of pos) {
      for (const c of pos) {
        if ((r < 9 && c < 9) || (r < 9 && c > size - 9) || (r > size - 9 && c < 9)) continue;
        for (let dr = -2; dr <= 2; dr++) {
          for (let dc = -2; dc <= 2; dc++) {
            assert.equal(m[r + dr][c + dc], Math.max(Math.abs(dr), Math.abs(dc)) !== 1, `alignement (${r},${c})`);
          }
        }
      }
    }
  }
});

test('QR : décodage complet (format, version, Reed-Solomon, UTF-8) sur des cas variés', () => {
  const cases = [
    ['a', { ecc: 'L' }, 1], ['a', { ecc: 'M' }, 1], ['a', { ecc: 'Q' }, 1], ['a', { ecc: 'H' }, 1],
    [OTP, {}, 8],
    ['otpauth://totp/MAirTrack:hélène.müller?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=MAirTrack&algorithm=SHA1&digits=6&period=30', {}, 8],
    ['Éléphant à côté du garçon — 漢字 😀', { ecc: 'Q' }, 5],
    ['Ünïcödé ßtraße ñ ç', { ecc: 'H' }, 4],
    [LONG, { ecc: 'L' }, 11], [LONG, { ecc: 'M' }, 13], [LONG, { ecc: 'Q' }, 16], [LONG, { ecc: 'H' }, 19],
    ['https://example.com/a/b/c?x=1&y=2#frag', { ecc: 'H' }, 5],
    ['V2 test 1234567890', { minVersion: 2 }, 2],
    ['V6 test', { ecc: 'L', minVersion: 6 }, 6],
    ['V7 test', { minVersion: 7 }, 7],
    ['V10 test', { ecc: 'Q', minVersion: 10 }, 10],
    ['V20 test', { ecc: 'H', minVersion: 20 }, 20],
    ['V40 test', { ecc: 'L', minVersion: 40 }, 40],
    ['é'.repeat(600), { ecc: 'H' }, 39],
    ['A'.repeat(2953), { ecc: 'L' }, 40],
    ['', {}, 1],
  ];
  for (let k = 0; k < 8; k++) cases.push(['masque ' + k + ' — forcé', { minVersion: 3, mask: k }, 3]);
  for (const [text, opts, expectedVer] of cases) {
    const r = QR.encode(text, opts);
    const d = decodeMatrix(r.modules);
    assert.equal(d.text, text);
    assert.deepEqual(d.bytes, [...Buffer.from(text, 'utf8')]);
    assert.equal(d.ver, expectedVer, `version pour ${text.slice(0, 20)}`);
    assert.equal(d.ver, r.version);
    assert.equal(d.ecc, opts.ecc || 'M');
    assert.equal(d.mask, r.mask);
    if (opts.mask !== undefined) assert.equal(r.mask, opts.mask);
  }
});

test('QR : le lecteur du test détecte une matrice altérée', () => {
  const r = QR.encode(OTP);
  const flip = (row, col) => r.modules.map((line, y) => line.map((v, x) => (y === row && x === col ? !v : v)));
  assert.throws(() => decodeMatrix(flip(r.size - 1, r.size - 1)), /Reed-Solomon/); // module de données
  assert.throws(() => decodeMatrix(flip(8, 0)), /format/); // information de format
});

test('QR : choix de la plus petite version (capacités du mode octet, UTF-8)', () => {
  assert.equal(QR.encode('x'.repeat(17), { ecc: 'L' }).version, 1);
  assert.equal(QR.encode('x'.repeat(18), { ecc: 'L' }).version, 2);
  assert.equal(QR.encode('x'.repeat(14), { ecc: 'M' }).version, 1);
  assert.equal(QR.encode('x'.repeat(15), { ecc: 'M' }).version, 2);
  assert.equal(QR.encode('x'.repeat(7), { ecc: 'H' }).version, 1);
  assert.equal(QR.encode('x'.repeat(8), { ecc: 'H' }).version, 2);
  assert.equal(QR.encode('é'.repeat(8), { ecc: 'L' }).version, 1); // 16 octets
  assert.equal(QR.encode('é'.repeat(9), { ecc: 'L' }).version, 2); // 18 octets
  assert.equal(QR.encode('x'.repeat(230), { ecc: 'L' }).version, 9); // compteur sur 8 bits
  assert.equal(QR.encode('x'.repeat(231), { ecc: 'L' }).version, 10); // compteur sur 16 bits
  assert.equal(QR.encode('A'.repeat(2953), { ecc: 'L' }).version, 40);
  assert.equal(QR.encode('A'.repeat(1273), { ecc: 'H' }).version, 40);
  assert.throws(() => QR.encode('A'.repeat(2954), { ecc: 'L' }), /trop long/);
  assert.throws(() => QR.encode('A'.repeat(1274), { ecc: 'H' }), /trop long/);
});

test('QR : matrices de référence validées par décodage externe (SHA-256)', () => {
  const refs = [
    ['a', { ecc: 'L' }, 3, '56bb324cb2e86a133cd29ca6f0f5d1cbd8846616406dea144628a3815cc19271'],
    ['a', { ecc: 'H' }, 0, '2ade26a3126ff85bd24b873a57cf3a4c22098c0a6691c40950943cfc870aa19f'],
    [OTP, {}, 4, '9b7ba630f623f1dbfc8abeeadf8cd9f9b1453b15efdb3fe6ab015f34a187b072'],
    ['otpauth://totp/MAirTrack:hélène.müller?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=MAirTrack&algorithm=SHA1&digits=6&period=30', {}, 2,
      '4d09ae65a1f9f40638d07c0ef37a30816cf9103d70d8a54db797bfac5c24366e'],
    ['Éléphant à côté du garçon — 漢字 😀', { ecc: 'Q' }, 6, '96585cab41e85bb2b289cbb01ee0cde48cadb75b5db08473d557bf16713d5054'],
    ['Ünïcödé ßtraße ñ ç', { ecc: 'H' }, 2, '060288bcb74eba25474c82e947a0bcb9c29f24b141ce3b63a07b27a8bff9477b'],
    [LONG, { ecc: 'L' }, 1, 'c0f5ecf37c3913785bc0bb8a0006ffe174426e89cc7c8c3e5293737d9471736c'],
    ['V2 test 1234567890', { minVersion: 2 }, 2, 'aff960867cd03ceb8931a627ff6f49308a7b3d82bc7ce35123c4c87d954d0b78'],
    ['V7 test', { minVersion: 7 }, 0, '9a70812fd8f2c81283a0d5c140ac2b7e65426a62308f25a48d3df7ae1eb93049'],
    ['V10 test', { ecc: 'Q', minVersion: 10 }, 0, '5b914a54e9a71a8366f48a4e00335f65389fcc507a7404f1b2653c9cf6fe1c35'],
    ['V20 test', { ecc: 'H', minVersion: 20 }, 4, 'b7f744a14412cb8348303a61097414fc1ed62eefe33351435ed4f1746116233b'],
    ['V40 test', { ecc: 'L', minVersion: 40 }, 4, '8423c6b0c0936176967ef20cbac138daf16cd740774fcb1a6e4379e081a5dcd9'],
  ];
  for (const [text, opts, mask, hash] of refs) {
    const r = QR.encode(text, opts);
    assert.equal(r.mask, mask, `masque choisi pour ${text.slice(0, 20)}`);
    assert.equal(sha(r.modules), hash, `matrice de ${text.slice(0, 20)}`);
  }
});

test('QR : rendu SVG', () => {
  const r = QR.encode(OTP);
  const svg = QR.toSvg(OTP);
  const total = r.size + 8;
  assert.match(svg, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg"/);
  assert.ok(svg.includes(`viewBox="0 0 ${total} ${total}"`));
  assert.ok(svg.includes('width="100%" height="100%"'));
  assert.ok(svg.includes('shape-rendering="crispEdges"'));
  assert.ok(svg.includes('role="img"') && svg.includes('aria-label="QR code"'));
  assert.ok(svg.includes(`<rect width="${total}" height="${total}" fill="#fff"/>`));
  assert.equal(svg.match(/<path /g).length, 1);
  // Le chemin couvre exactement les modules noirs, décalés de la marge.
  const d = svg.match(/ d="([^"]*)"/)[1];
  const drawn = Array.from({ length: r.size }, () => new Array(r.size).fill(false));
  for (const [, x, y, w] of d.matchAll(/M(\d+) (\d+)h(\d+)v1h-\3z/g)) {
    for (let i = 0; i < +w; i++) drawn[+y - 4][+x - 4 + i] = true;
  }
  assert.deepEqual(drawn, r.modules);
  assert.equal(d.replace(/M(\d+) (\d+)h(\d+)v1h-\3z/g, ''), '');
  // Options : échelle et marge.
  const scaled = QR.toSvg('abc', { scale: 5, margin: 2 });
  assert.ok(scaled.includes('viewBox="0 0 25 25"') && scaled.includes('width="125" height="125"'));
  assert.ok(QR.toSvg('abc', { margin: 0 }).includes('viewBox="0 0 21 21"'));
});
