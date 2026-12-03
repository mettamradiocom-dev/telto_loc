'use strict';

/**
 * Certificat X.509 v3 auto-signé généré en JavaScript pur (sans openssl ni dépendance, fonctionne
 * aussi sous Windows) : petit encodeur DER/ASN.1, clé ECDSA P-256, signature ecdsa-with-SHA256.
 *
 * Extensions : subjectAltName (noms DNS et adresses IP), basicConstraints CA:FALSE, keyUsage
 * digitalSignature, extendedKeyUsage serverAuth, subjectKeyIdentifier.
 */

const crypto = require('node:crypto');
const net = require('node:net');
const os = require('node:os');
const { domainToASCII } = require('node:url');

/* ------------------------------ Encodeur DER ------------------------------ */

function derLength(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  for (let v = n; v > 0; v >>>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

/** Élément TLV (tag, longueur, valeur). */
const tlv = (tag, ...content) => {
  const body = Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
};

const der = {
  sequence: (...items) => tlv(0x30, ...items),
  set: (...items) => tlv(0x31, ...items),
  /** Entier positif à partir d'octets non signés (big-endian) ou d'un petit nombre. */
  integer(value) {
    let b = Buffer.isBuffer(value) ? value : Buffer.from([value]);
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    b = b.subarray(i);
    if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
    return tlv(0x02, b);
  },
  boolean: (v) => tlv(0x01, Buffer.from([v ? 0xff : 0x00])),
  oid(dotted) {
    const parts = dotted.split('.').map(Number);
    const out = [40 * parts[0] + parts[1]];
    for (const p of parts.slice(2)) {
      const chunk = [p & 0x7f];
      for (let v = Math.floor(p / 128); v > 0; v = Math.floor(v / 128)) chunk.unshift(0x80 | (v & 0x7f));
      out.push(...chunk);
    }
    return tlv(0x06, Buffer.from(out));
  },
  utf8: (s) => tlv(0x0c, Buffer.from(s, 'utf8')),
  octetString: (b) => tlv(0x04, b),
  /** BIT STRING sans bits inutilisés (clé, signature). */
  bitString: (b, unusedBits = 0) => tlv(0x03, Buffer.from([unusedBits]), b),
  /** UTCTime jusqu'en 2049, GeneralizedTime ensuite (RFC 5280 §4.1.2.5). */
  time(date) {
    const iso = date.toISOString(); // AAAA-MM-JJTHH:MM:SS.sssZ
    const digits = iso.slice(0, 19).replace(/[-:T]/g, '') + 'Z';
    const year = date.getUTCFullYear();
    return year < 2050 ? tlv(0x17, Buffer.from(digits.slice(2), 'ascii')) : tlv(0x18, Buffer.from(digits, 'ascii'));
  },
  /** Contexte [n] explicite (construit). */
  explicit: (n, ...content) => tlv(0xa0 | n, ...content),
};

const OID = {
  ecdsaWithSha256: '1.2.840.10045.4.3.2',
  commonName: '2.5.4.3',
  organization: '2.5.4.10',
  subjectKeyIdentifier: '2.5.29.14',
  keyUsage: '2.5.29.15',
  subjectAltName: '2.5.29.17',
  basicConstraints: '2.5.29.19',
  extKeyUsage: '2.5.29.37',
  serverAuth: '1.3.6.1.5.5.7.3.1',
};

/* ----------------------------- Noms et adresses ----------------------------- */

/** Adresse IPv6 (texte) vers ses 16 octets. */
function ipv6Bytes(text) {
  let s = text.split('%')[0];
  let tail4 = [];
  const v4 = s.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    tail4 = v4[1].split('.').map(Number);
    s = s.slice(0, -v4[1].length) + '0:0'; // place réservée, remplacée ensuite
  }
  const [head, rest] = s.includes('::') ? s.split('::') : [s, null];
  const h = head ? head.split(':') : [];
  const t = rest ? rest.split(':') : [];
  const groups = rest === null ? h : [...h, ...Array(8 - h.length - t.length).fill('0'), ...t];
  const out = Buffer.alloc(16);
  groups.forEach((g, i) => out.writeUInt16BE(parseInt(g || '0', 16), i * 2));
  if (tail4.length) Buffer.from(tail4).copy(out, 12);
  return out;
}

const ipBytes = (ip) => (net.isIPv4(ip) ? Buffer.from(ip.split('.').map(Number)) : ipv6Bytes(ip));

/**
 * Normalise un nom d'hôte saisi librement (PUBLIC_HOST, nom de la machine) :
 * retire le schéma, le chemin et le port. Renvoie { type: 'ip' | 'dns', value } ou null.
 */
function parseHostName(input) {
  let h = String(input || '').trim();
  if (!h) return null;
  h = h.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split('/')[0];
  if (h.startsWith('[')) h = h.slice(1, h.indexOf(']') > 0 ? h.indexOf(']') : undefined);
  else if ((h.match(/:/g) || []).length === 1) h = h.split(':')[0];
  if (net.isIP(h.split('%')[0])) return { type: 'ip', value: h.split('%')[0] };
  const ascii = domainToASCII(h.toLowerCase()).replace(/\.$/, '');
  if (!ascii || ascii.length > 253 || !/^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$/.test(ascii)) return null;
  return { type: 'dns', value: ascii };
}

/**
 * Noms que doit couvrir le certificat auto-signé : localhost, 127.0.0.1, ::1, le nom de la machine
 * et PUBLIC_HOST (IP ou DNS selon sa forme). Doublons et noms invalides écartés.
 */
function defaultNames(publicHost, hostname = os.hostname()) {
  const list = [
    { type: 'dns', value: 'localhost' },
    { type: 'ip', value: '127.0.0.1' },
    { type: 'ip', value: '::1' },
    parseHostName(hostname),
    parseHostName(publicHost),
  ].filter(Boolean);
  const seen = new Set();
  return list.filter((n) => {
    const key = n.type === 'ip' ? `ip:${ipBytes(n.value).toString('hex')}` : `dns:${n.value}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/** Vrai si le certificat (crypto.X509Certificate) couvre ce nom. */
function certCoversName(x509, name) {
  return name.type === 'ip'
    ? x509.checkIP(name.value) !== undefined
    : x509.checkHost(name.value, { subject: 'never' }) !== undefined;
}

/* ------------------------------ Génération ------------------------------ */

const toPem = (label, derBuf) =>
  `-----BEGIN ${label}-----\n${derBuf.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;

/**
 * Génère une clé ECDSA P-256 et un certificat auto-signé.
 * @param {object} opts { names: [{type, value}], days = 825, commonName }
 * @returns {{ cert: string, key: string, x509: crypto.X509Certificate }}
 */
function generateSelfSigned({ names, days = 825, commonName } = {}) {
  if (!names || !names.length) names = defaultNames('');
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki = publicKey.export({ type: 'spki', format: 'der' });

  const cn = commonName || (names.find((n) => n.type === 'dns' && n.value !== 'localhost') || names[0]).value;
  const name = der.sequence(
    der.set(der.sequence(der.oid(OID.organization), der.utf8('MAirTrack (certificat auto-signé)'))),
    der.set(der.sequence(der.oid(OID.commonName), der.utf8(cn))),
  );

  const serial = crypto.randomBytes(16);
  serial[0] = (serial[0] & 0x7f) | 0x40; // positif, sans zéro de tête
  const now = Date.now();
  const notBefore = new Date(now - 3600 * 1000); // tolérance d'horloge d'une heure
  const notAfter = new Date(now + days * 86400 * 1000);

  // Clé publique brute (contenu du BIT STRING de la SPKI) pour l'identifiant de clé
  const spkiKeyBits = spki.subarray(spki.length - 65);
  const ski = crypto.createHash('sha1').update(spkiKeyBits).digest();

  const san = der.sequence(...names.map((n) => (n.type === 'ip'
    ? tlv(0x87, ipBytes(n.value)) // iPAddress [7]
    : tlv(0x82, Buffer.from(n.value, 'ascii'))))); // dNSName [2]

  const extension = (oid, critical, value) => der.sequence(der.oid(oid), ...(critical ? [der.boolean(true)] : []), der.octetString(value));
  const extensions = der.explicit(3, der.sequence(
    extension(OID.subjectAltName, false, san),
    extension(OID.basicConstraints, true, der.sequence()), // CA:FALSE (valeur par défaut omise)
    extension(OID.keyUsage, true, der.bitString(Buffer.from([0x80]), 7)), // digitalSignature
    extension(OID.extKeyUsage, false, der.sequence(der.oid(OID.serverAuth))),
    extension(OID.subjectKeyIdentifier, false, der.octetString(ski)),
  ));

  const sigAlg = der.sequence(der.oid(OID.ecdsaWithSha256));
  const tbs = der.sequence(
    der.explicit(0, der.integer(2)), // version v3
    der.integer(serial),
    sigAlg,
    name, // émetteur = sujet (auto-signé)
    der.sequence(der.time(notBefore), der.time(notAfter)),
    name,
    spki,
    extensions,
  );
  const signature = crypto.sign('sha256', tbs, privateKey); // ECDSA encodé en DER
  const certDer = der.sequence(tbs, sigAlg, der.bitString(signature));

  const cert = toPem('CERTIFICATE', certDer);
  const key = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const x509 = new crypto.X509Certificate(cert);
  if (!x509.verify(publicKey)) throw new Error('Certificat auto-signé généré invalide (signature)');
  return { cert, key, x509 };
}

module.exports = { generateSelfSigned, defaultNames, parseHostName, certCoversName, ipv6Bytes, der };
