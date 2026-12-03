/*
 * MAirQR : générateur de QR code en JavaScript pur (ISO/IEC 18004), sans dépendance.
 *
 * Utilisé pour afficher le QR de configuration Google Authenticator (URI otpauth://...).
 * - Mode octet uniquement (le texte est encodé en UTF-8, les accents sont donc acceptés).
 * - Versions 1 à 40 (la plus petite version suffisante est choisie automatiquement).
 * - Niveaux de correction L, M, Q, H ; Reed-Solomon sur GF(256), blocs et entrelacement.
 * - Les 8 masques sont évalués (règles de pénalité N1 à N4) et le meilleur est retenu.
 *
 * Chargement : <script src="js/qr.js"> (expose window.MAirQR) ou require() sous Node.
 *
 * API :
 *   MAirQR.encode(texte, { ecc: 'M' })  -> { size, modules, version, ecc, mask }
 *       modules[y][x] === true : module noir (y = ligne, x = colonne).
 *   MAirQR.toSvg(texte, { ecc: 'M', margin: 4, scale })  -> chaîne SVG
 *       sans `scale`, width/height valent 100 % (taille fixée par le conteneur CSS).
 * Options avancées de encode (tests) : `minVersion` (1-40), `mask` (0-7, impose le masque).
 */
(function (root, factory) {
  'use strict';
  const lib = factory();
  if (typeof module === 'object' && module && module.exports) module.exports = lib;
  if (typeof window !== 'undefined') window.MAirQR = lib;
  else if (root && typeof root === 'object' && typeof module === 'undefined') root.MAirQR = lib;
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // ---------------------------------------------------------------------------
  // Tables du standard (index = version, l'index 0 est inutilisé).
  // ---------------------------------------------------------------------------

  // Bits de format associés à chaque niveau (attention : L=01, M=00, Q=11, H=10).
  const ECC_FORMAT_BITS = { L: 1, M: 0, Q: 3, H: 2 };

  // Nombre d'octets de correction par bloc.
  const ECC_PER_BLOCK = {
    L: [-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    M: [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28],
    Q: [-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    H: [-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
  };

  // Nombre de blocs Reed-Solomon.
  const NUM_BLOCKS = {
    L: [-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25],
    M: [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49],
    Q: [-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68],
    H: [-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81],
  };

  // Nombre de modules disponibles pour les données (+ correction) d'une version :
  // surface totale moins motifs de repérage, synchronisation, alignement, format et version.
  function rawDataModules(ver) {
    let n = (16 * ver + 128) * ver + 64;
    if (ver >= 2) {
      const numAlign = Math.floor(ver / 7) + 2;
      n -= (25 * numAlign - 10) * numAlign - 55;
      if (ver >= 7) n -= 36;
    }
    return n;
  }

  // Nombre d'octets de données utiles (hors correction) pour une version et un niveau.
  function dataCodewords(ver, ecc) {
    return Math.floor(rawDataModules(ver) / 8) - ECC_PER_BLOCK[ecc][ver] * NUM_BLOCKS[ecc][ver];
  }

  // Centres des motifs d'alignement (mêmes valeurs en ligne et en colonne).
  function alignmentPositions(ver) {
    if (ver === 1) return [];
    const size = ver * 4 + 17;
    const numAlign = Math.floor(ver / 7) + 2;
    const step = Math.floor((ver * 8 + numAlign * 3 + 5) / (numAlign * 4 - 4)) * 2;
    const result = [6];
    for (let pos = size - 7; result.length < numAlign; pos -= step) result.splice(1, 0, pos);
    return result;
  }

  // ---------------------------------------------------------------------------
  // Reed-Solomon sur GF(256), polynôme primitif x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
  // ---------------------------------------------------------------------------

  const EXP = new Uint8Array(512);
  const LOG = new Uint8Array(256);
  (function initGalois() {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      EXP[i] = x;
      LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
  })();

  function gfMul(a, b) {
    return a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]];
  }

  // Polynôme générateur (x - α^0)(x - α^1)...(x - α^(degré-1)), coefficient dominant omis.
  function rsDivisor(degree) {
    const result = new Array(degree).fill(0);
    result[degree - 1] = 1;
    let rootVal = 1;
    for (let i = 0; i < degree; i++) {
      for (let j = 0; j < degree; j++) {
        result[j] = gfMul(result[j], rootVal);
        if (j + 1 < degree) result[j] ^= result[j + 1];
      }
      rootVal = gfMul(rootVal, 2);
    }
    return result;
  }

  // Reste de la division polynomiale des données par le générateur = octets de correction.
  function rsRemainder(data, divisor) {
    const result = new Array(divisor.length).fill(0);
    for (const b of data) {
      const factor = b ^ result.shift();
      result.push(0);
      for (let i = 0; i < divisor.length; i++) result[i] ^= gfMul(divisor[i], factor);
    }
    return result;
  }

  // ---------------------------------------------------------------------------
  // Construction du flux de bits et des blocs.
  // ---------------------------------------------------------------------------

  function utf8Bytes(text) {
    if (typeof TextEncoder !== 'undefined') return Array.from(new TextEncoder().encode(text));
    return Array.from(unescape(encodeURIComponent(text)), (c) => c.charCodeAt(0));
  }

  // Octets de données : mode octet (0100), compteur, données, terminateur, bourrage.
  function buildDataCodewords(bytes, ver, ecc) {
    const bits = [];
    const push = (val, len) => { for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
    const capacityBits = dataCodewords(ver, ecc) * 8;
    push(0x4, 4);
    push(bytes.length, ver <= 9 ? 8 : 16);
    for (const b of bytes) push(b, 8);
    push(0, Math.min(4, capacityBits - bits.length)); // terminateur (jusqu'à 4 zéros)
    push(0, (8 - (bits.length % 8)) % 8); // alignement sur un octet
    const out = [];
    for (let i = 0; i < bits.length; i += 8) {
      let v = 0;
      for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
      out.push(v);
    }
    for (let pad = 0xec; out.length < capacityBits / 8; pad ^= 0xec ^ 0x11) out.push(pad);
    return out;
  }

  // Découpe en blocs (courts puis longs d'un octet), calcule la correction, entrelace.
  function addEccAndInterleave(data, ver, ecc) {
    const numBlocks = NUM_BLOCKS[ecc][ver];
    const eccLen = ECC_PER_BLOCK[ecc][ver];
    const rawCodewords = Math.floor(rawDataModules(ver) / 8);
    const numShort = numBlocks - (rawCodewords % numBlocks);
    const shortLen = Math.floor(rawCodewords / numBlocks); // longueur totale d'un bloc court
    const divisor = rsDivisor(eccLen);
    const blocks = [];
    for (let i = 0, k = 0; i < numBlocks; i++) {
      const len = shortLen - eccLen + (i < numShort ? 0 : 1);
      const dat = data.slice(k, k + len);
      k += len;
      const eccBytes = rsRemainder(dat, divisor);
      if (i < numShort) dat.push(null); // case vide pour aligner les blocs courts
      blocks.push(dat.concat(eccBytes));
    }
    const result = [];
    for (let i = 0; i < blocks[0].length; i++) {
      for (let j = 0; j < blocks.length; j++) {
        if (blocks[j][i] !== null) result.push(blocks[j][i]);
      }
    }
    return result;
  }

  // ---------------------------------------------------------------------------
  // Construction de la matrice.
  // ---------------------------------------------------------------------------

  function makeGrid(size, val) {
    return Array.from({ length: size }, () => new Array(size).fill(val));
  }

  // Motifs fixes : repérage, séparateurs, synchronisation, alignement, zones réservées.
  function drawFunctionPatterns(q) {
    const { size, ver } = q;
    for (let i = 0; i < size; i++) {
      setFn(q, 6, i, i % 2 === 0); // synchronisation verticale
      setFn(q, i, 6, i % 2 === 0); // synchronisation horizontale
    }
    // Motifs de repérage 7x7 + séparateurs blancs (anneau de distance 4).
    for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]]) {
      for (let dy = -4; dy <= 4; dy++) {
        for (let dx = -4; dx <= 4; dx++) {
          const x = cx + dx, y = cy + dy;
          if (x < 0 || y < 0 || x >= size || y >= size) continue;
          const d = Math.max(Math.abs(dx), Math.abs(dy));
          setFn(q, x, y, d !== 2 && d !== 4);
        }
      }
    }
    // Motifs d'alignement 5x5 (sauf aux trois coins occupés par le repérage).
    const pos = alignmentPositions(ver);
    const n = pos.length;
    for (let i = 0; i < n; i++) {
      for (let j = 0; j < n; j++) {
        if ((i === 0 && j === 0) || (i === 0 && j === n - 1) || (i === n - 1 && j === 0)) continue;
        for (let dy = -2; dy <= 2; dy++) {
          for (let dx = -2; dx <= 2; dx++) {
            setFn(q, pos[i] + dx, pos[j] + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
          }
        }
      }
    }
    drawFormatBits(q, 0); // réserve les zones de format (réécrites après choix du masque)
    drawVersionBits(q);
  }

  function setFn(q, x, y, dark) {
    q.modules[y][x] = dark;
    q.isFunction[y][x] = true;
  }

  // Informations de format : 2 bits de niveau + 3 bits de masque, code BCH(15,5), XOR 0x5412.
  function formatBits(ecc, mask) {
    const data = (ECC_FORMAT_BITS[ecc] << 3) | mask;
    let rem = data;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    return ((data << 10) | rem) ^ 0x5412;
  }

  function drawFormatBits(q, mask) {
    const { size } = q;
    const bits = formatBits(q.ecc, mask);
    const bit = (i) => ((bits >>> i) & 1) === 1;
    // Première copie, autour du repérage en haut à gauche.
    for (let i = 0; i <= 5; i++) setFn(q, 8, i, bit(i));
    setFn(q, 8, 7, bit(6));
    setFn(q, 8, 8, bit(7));
    setFn(q, 7, 8, bit(8));
    for (let i = 9; i < 15; i++) setFn(q, 14 - i, 8, bit(i));
    // Seconde copie, répartie sous le repérage haut droite et à droite du repérage bas gauche.
    for (let i = 0; i < 8; i++) setFn(q, size - 1 - i, 8, bit(i));
    for (let i = 8; i < 15; i++) setFn(q, 8, size - 15 + i, bit(i));
    setFn(q, 8, size - 8, true); // module toujours noir
  }

  // Informations de version (versions >= 7) : 6 bits + code BCH(18,6), deux blocs 6x3.
  function versionBits(ver) {
    let rem = ver;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    return (ver << 12) | rem;
  }

  function drawVersionBits(q) {
    if (q.ver < 7) return;
    const bits = versionBits(q.ver);
    for (let i = 0; i < 18; i++) {
      const dark = ((bits >>> i) & 1) === 1;
      const a = q.size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFn(q, a, b, dark); // bloc en haut à droite
      setFn(q, b, a, dark); // bloc en bas à gauche
    }
  }

  // Placement des octets en zigzag, colonnes de 2 modules, de droite à gauche.
  function drawCodewords(q, codewords) {
    const { size } = q;
    let i = 0;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5; // la colonne de synchronisation est sautée
      const upward = ((right + 1) & 2) === 0;
      for (let vert = 0; vert < size; vert++) {
        const y = upward ? size - 1 - vert : vert;
        for (let j = 0; j < 2; j++) {
          const x = right - j;
          if (q.isFunction[y][x]) continue;
          if (i < codewords.length * 8) {
            q.modules[y][x] = ((codewords[i >>> 3] >>> (7 - (i & 7))) & 1) === 1;
            i++;
          } // sinon : bits de reste, laissés blancs (0)
        }
      }
    }
  }

  // Conditions des 8 masques (x = colonne, y = ligne) : module inversé si vrai.
  const MASKS = [
    (x, y) => (x + y) % 2 === 0,
    (x, y) => y % 2 === 0,
    (x) => x % 3 === 0,
    (x, y) => (x + y) % 3 === 0,
    (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
    (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
    (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
    (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
  ];

  // Application d'un masque (XOR) : appeler deux fois l'annule.
  function applyMask(q, mask) {
    const fn = MASKS[mask];
    for (let y = 0; y < q.size; y++) {
      for (let x = 0; x < q.size; x++) {
        if (!q.isFunction[y][x] && fn(x, y)) q.modules[y][x] = !q.modules[y][x];
      }
    }
  }

  // Pénalité d'une matrice (règles N1 à N4 de la norme).
  function penalty(m) {
    const size = m.length;
    let score = 0;
    let dark = 0;
    // Lit la ligne (horiz = true) ou la colonne d'indice k.
    const line = (k, horiz) => Array.from({ length: size }, (_, i) => (horiz ? m[k][i] : m[i][k]));
    const finderA = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0];
    const finderB = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1];
    for (let k = 0; k < size; k++) {
      for (const horiz of [true, false]) {
        const l = line(k, horiz);
        // N1 : suites d'au moins 5 modules de même couleur (3 + longueur au-delà de 5).
        let run = 1;
        for (let i = 1; i <= size; i++) {
          if (i < size && l[i] === l[i - 1]) run++;
          else {
            if (run >= 5) score += 3 + (run - 5);
            run = 1;
          }
        }
        // N3 : motif 1:1:3:1:1 bordé de 4 modules blancs (40 points chacun).
        for (let i = 0; i + 11 <= size; i++) {
          let a = true, b = true;
          for (let j = 0; j < 11 && (a || b); j++) {
            const v = l[i + j] ? 1 : 0;
            if (v !== finderA[j]) a = false;
            if (v !== finderB[j]) b = false;
          }
          if (a) score += 40;
          if (b) score += 40;
        }
      }
    }
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        if (m[y][x]) dark++;
        // N2 : blocs 2x2 de même couleur (3 points chacun).
        if (x + 1 < size && y + 1 < size) {
          const c = m[y][x];
          if (m[y][x + 1] === c && m[y + 1][x] === c && m[y + 1][x + 1] === c) score += 3;
        }
      }
    }
    // N4 : écart à 50 % de modules noirs, 10 points par tranche de 5 %.
    score += 10 * Math.floor(Math.abs((dark * 100) / (size * size) - 50) / 5);
    return score;
  }

  // ---------------------------------------------------------------------------
  // API publique.
  // ---------------------------------------------------------------------------

  function encode(text, opts) {
    const o = opts || {};
    const ecc = String(o.ecc || 'M').toUpperCase();
    if (!(ecc in ECC_FORMAT_BITS)) throw new Error('Niveau de correction invalide : ' + o.ecc);
    const bytes = utf8Bytes(String(text));
    let ver = Math.max(1, Math.min(40, o.minVersion | 0 || 1));
    for (; ver <= 40; ver++) {
      const needed = 4 + (ver <= 9 ? 8 : 16) + bytes.length * 8;
      if (needed <= dataCodewords(ver, ecc) * 8) break;
    }
    if (ver > 40) throw new Error('Texte trop long pour un QR code (' + bytes.length + ' octets)');

    const size = ver * 4 + 17;
    const q = { ver, ecc, size, modules: makeGrid(size, false), isFunction: makeGrid(size, false) };
    drawFunctionPatterns(q);
    drawCodewords(q, addEccAndInterleave(buildDataCodewords(bytes, ver, ecc), ver, ecc));

    // Choix du masque : celui de plus faible pénalité (ou celui imposé).
    let mask = o.mask;
    if (!(Number.isInteger(mask) && mask >= 0 && mask <= 7)) {
      let best = Infinity;
      for (let k = 0; k < 8; k++) {
        applyMask(q, k);
        drawFormatBits(q, k);
        const p = penalty(q.modules);
        if (p < best) { best = p; mask = k; }
        applyMask(q, k); // annule le masque
      }
    }
    applyMask(q, mask);
    drawFormatBits(q, mask);
    return { size, modules: q.modules, version: ver, ecc, mask };
  }

  function toSvg(text, opts) {
    const o = opts || {};
    const qr = encode(text, o);
    const margin = o.margin === undefined ? 4 : Math.max(0, o.margin | 0);
    const total = qr.size + 2 * margin;
    // Un sous-chemin par suite horizontale de modules noirs : chemin compact.
    let d = '';
    for (let y = 0; y < qr.size; y++) {
      const row = qr.modules[y];
      for (let x = 0; x < qr.size; ) {
        if (!row[x]) { x++; continue; }
        let end = x;
        while (end < qr.size && row[end]) end++;
        d += 'M' + (x + margin) + ' ' + (y + margin) + 'h' + (end - x) + 'v1h-' + (end - x) + 'z';
        x = end;
      }
    }
    const dim = o.scale > 0 ? String(total * o.scale) : '100%';
    return (
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + total + ' ' + total + '"' +
      ' width="' + dim + '" height="' + dim + '" shape-rendering="crispEdges"' +
      ' role="img" aria-label="QR code">' +
      '<rect width="' + total + '" height="' + total + '" fill="#fff"/>' +
      '<path d="' + d + '" fill="#000"/></svg>'
    );
  }

  return { encode, toSvg };
});
