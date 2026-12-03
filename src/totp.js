'use strict';

/**
 * Mots de passe à usage unique basés sur le temps (TOTP, RFC 6238 / HOTP, RFC 4226),
 * compatibles Google Authenticator, Microsoft Authenticator, FreeOTP, Aegis…
 * Paramètres retenus : HMAC-SHA1, 6 chiffres, période 30 s, secret de 20 octets encodé en base32.
 */

const crypto = require('node:crypto');

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const DEFAULTS = { period: 30, digits: 6, algorithm: 'sha1' };

/** Encode des octets en base32 (RFC 4648), sans remplissage « = » (format attendu par otpauth://). */
function base32Encode(buf) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32[(value << (5 - bits)) & 31];
  return out;
}

/** Décode du base32 ; tolère minuscules, espaces, tirets et « = ». Lève une erreur sur un caractère invalide. */
function base32Decode(str) {
  const clean = String(str).toUpperCase().replace(/[\s=-]/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const c of clean) {
    const v = BASE32.indexOf(c);
    if (v < 0) throw new Error(`Caractère base32 invalide : ${c}`);
    value = (value << 5) | v;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** Nouveau secret aléatoire (20 octets = 160 bits, taille recommandée pour SHA-1), en base32. */
function generateSecret(bytes = 20) {
  return base32Encode(crypto.randomBytes(bytes));
}

/** HOTP (RFC 4226) : clé brute (Buffer), compteur entier. */
function hotp(key, counter, { digits = DEFAULTS.digits, algorithm = DEFAULTS.algorithm } = {}) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const mac = crypto.createHmac(algorithm, key).update(msg).digest();
  const offset = mac[mac.length - 1] & 0x0f;
  const bin = ((mac[offset] & 0x7f) << 24) | (mac[offset + 1] << 16) | (mac[offset + 2] << 8) | mac[offset + 3];
  return String(bin % 10 ** digits).padStart(digits, '0');
}

/** Pas de temps (compteur TOTP) pour un instant en millisecondes. */
function timeStep(time = Date.now(), period = DEFAULTS.period) {
  return Math.floor(time / 1000 / period);
}

const keyOf = (secret) => (Buffer.isBuffer(secret) ? secret : base32Decode(secret));

/**
 * Code TOTP. secret : base32 (ou Buffer brut). options : time (ms) ou step, period, digits, algorithm.
 */
function totp(secret, { time = Date.now(), step, period = DEFAULTS.period, digits = DEFAULTS.digits, algorithm = DEFAULTS.algorithm } = {}) {
  const counter = step ?? timeStep(time, period);
  return hotp(keyOf(secret), counter, { digits, algorithm });
}

/**
 * Vérifie un code TOTP avec une tolérance de ±window pas de temps (décalage d'horloge du téléphone).
 * lastStep : dernier pas déjà accepté pour ce compte ; ce pas et les précédents sont refusés
 * (un code intercepté ne peut pas être rejoué).
 * Retourne le pas de temps correspondant (à mémoriser), ou null.
 */
function verifyTotp(secret, code, { time = Date.now(), window = 1, lastStep = null, period = DEFAULTS.period, digits = DEFAULTS.digits, algorithm = DEFAULTS.algorithm } = {}) {
  const clean = String(code ?? '').replace(/\s/g, '');
  if (!new RegExp(`^\\d{${digits}}$`).test(clean)) return null;
  let key;
  try { key = keyOf(secret); } catch { return null; }
  if (!key.length) return null;
  const now = timeStep(time, period);
  const expected = Buffer.from(clean);
  let found = null;
  // Toutes les valeurs de la fenêtre sont calculées (durée indépendante de la position du code)
  for (let s = now - window; s <= now + window; s++) {
    const candidate = Buffer.from(hotp(key, s, { digits, algorithm }));
    if (crypto.timingSafeEqual(candidate, expected) && found === null && (lastStep === null || s > lastStep)) found = s;
  }
  return found;
}

/** URL otpauth:// à encoder dans le QR code. */
function otpauthUrl({ secret, account, issuer = 'MAirTrack', period = DEFAULTS.period, digits = DEFAULTS.digits }) {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  const q = `secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=${digits}&period=${period}`;
  return `otpauth://totp/${label}?${q}`;
}

module.exports = { base32Encode, base32Decode, generateSecret, hotp, totp, timeStep, verifyTotp, otpauthUrl, DEFAULTS };
