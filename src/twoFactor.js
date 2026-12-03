'use strict';

/**
 * Double authentification (2FA) obligatoire : TOTP (src/totp.js) + codes de secours.
 *
 * Connexion en deux temps (routes dans src/api.js) :
 *   1. mot de passe correct -> « challenge » (jeton aléatoire en mémoire, 5 min, quelques essais),
 *      sans session ; avec un nouveau secret proposé si le compte n'a pas encore de 2FA ;
 *   2. code TOTP (ou code de secours) correct pour ce challenge -> création de la session.
 * Le secret TOTP reste en base (il doit pouvoir recalculer les codes) et n'est jamais renvoyé par l'API
 * une fois la 2FA activée. Les codes de secours sont stockés hachés (SHA-256 salé) et à usage unique.
 */

const crypto = require('node:crypto');
const { generateSecret, verifyTotp, otpauthUrl } = require('./totp');
const { transaction } = require('./db');

const ISSUER = 'MAirTrack';
const CHALLENGE_TTL_MS = 5 * 60 * 1000;
const CHALLENGE_MAX_TRIES = 5;
const RECOVERY_COUNT = 10;
// Sans caractères ambigus (0/o, 1/l/i) : 31 symboles, 8 caractères ≈ 40 bits par code
const RECOVERY_ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789';
const RECOVERY_RE = new RegExp(`^[${RECOVERY_ALPHABET}]{8}$`);

const normalizeRecovery = (code) => String(code ?? '').toLowerCase().replace(/[\s-]/g, '');
const looksLikeTotp = (code) => /^\d{6}$/.test(String(code ?? '').replace(/\s/g, ''));

function newRecoveryCode() {
  let s = '';
  for (let i = 0; i < 8; i++) s += RECOVERY_ALPHABET[crypto.randomInt(RECOVERY_ALPHABET.length)];
  return `${s.slice(0, 4)}-${s.slice(4)}`;
}

function hashRecovery(code, salt = crypto.randomBytes(16)) {
  const h = crypto.createHash('sha256').update(salt).update(normalizeRecovery(code)).digest('hex');
  return `sha256$${salt.toString('hex')}$${h}`;
}

function recoveryMatches(code, stored) {
  const [algo, saltHex, hashHex] = String(stored).split('$');
  if (algo !== 'sha256' || !saltHex || !hashHex) return false;
  const actual = Buffer.from(hashRecovery(code, Buffer.from(saltHex, 'hex')).split('$')[2], 'hex');
  const expected = Buffer.from(hashHex, 'hex');
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

/** Désactive la 2FA d'un compte (à reconfigurer à la prochaine connexion) et ferme ses sessions. */
function resetTwoFactor(db, userId) {
  return transaction(db, () => {
    const r = db.prepare('UPDATE users SET totp_secret = NULL, totp_enabled = 0, totp_last_step = NULL WHERE id = ?').run(userId);
    db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(userId);
    db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
    return Number(r.changes) > 0;
  });
}

function createTwoFactor(db, { issuer = ISSUER } = {}) {
  const challenges = new Map();

  const stmt = {
    user: db.prepare('SELECT * FROM users WHERE id = ?'),
    useStep: db.prepare(`UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_enabled = 1
      AND (totp_last_step IS NULL OR totp_last_step < ?)`),
    enable: db.prepare('UPDATE users SET totp_secret = ?, totp_enabled = 1, totp_last_step = ? WHERE id = ?'),
    unusedCodes: db.prepare('SELECT id, code_hash FROM recovery_codes WHERE user_id = ? AND used_at IS NULL'),
    useCode: db.prepare('UPDATE recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL'),
    deleteCodes: db.prepare('DELETE FROM recovery_codes WHERE user_id = ?'),
    insertCode: db.prepare('INSERT INTO recovery_codes (user_id, code_hash, created_at) VALUES (?, ?, ?)'),
    countCodes: db.prepare('SELECT COUNT(*) AS n FROM recovery_codes WHERE user_id = ? AND used_at IS NULL'),
  };

  /* ---------- Challenges (étape intermédiaire de connexion, en mémoire) ---------- */

  function purgeChallenges(now = Date.now()) {
    for (const [k, c] of challenges) if (c.expires <= now) challenges.delete(k);
  }

  /** data : { kind: 'totp' | 'setup' | 'reconfigure', userId, username, secret? }. Retourne le jeton. */
  function createChallenge(data) {
    purgeChallenges();
    const token = crypto.randomBytes(32).toString('base64url');
    challenges.set(token, { ...data, tries: 0, expires: Date.now() + CHALLENGE_TTL_MS });
    return token;
  }

  function getChallenge(token, kind) {
    const c = typeof token === 'string' ? challenges.get(token) : null;
    if (!c) return null;
    if (c.expires <= Date.now()) {
      challenges.delete(token);
      return null;
    }
    return c.kind === kind ? c : null;
  }

  /** Essai raté sur un challenge : invalidé après quelques essais (usage limité). */
  function failChallenge(token) {
    const c = challenges.get(token);
    if (c && ++c.tries >= CHALLENGE_MAX_TRIES) challenges.delete(token);
  }

  const dropChallenge = (token) => challenges.delete(token);

  /** Supprime les challenges en cours d'un compte (2FA réinitialisée, compte supprimé…). */
  function dropUserChallenges(userId) {
    for (const [k, c] of challenges) if (c.userId === userId) challenges.delete(k);
  }

  /* ---------- Codes ---------- */

  /** Nouveau secret à proposer : { secret, otpauthUrl }. */
  function proposeSecret(username) {
    const secret = generateSecret();
    return { secret, otpauthUrl: otpauthUrl({ secret, account: username, issuer }) };
  }

  /**
   * Vérifie un code TOTP (anti-rejeu : le pas de temps accepté est mémorisé) ou, si allowRecovery,
   * un code de secours (alors consommé). Retourne { method: 'totp' | 'recovery', recoveryCodesLeft } ou null.
   */
  function verifyCode(userId, code, { allowRecovery = true } = {}) {
    const user = stmt.user.get(userId);
    if (!user || user.totp_enabled !== 1 || !user.totp_secret) return null;
    if (looksLikeTotp(code)) {
      const step = verifyTotp(user.totp_secret, code, { lastStep: user.totp_last_step });
      // Mise à jour conditionnelle : un même code présenté deux fois n'est accepté qu'une fois
      if (step !== null && Number(stmt.useStep.run(step, userId, step).changes) === 1) {
        return { method: 'totp', recoveryCodesLeft: recoveryCodesLeft(userId) };
      }
      return null;
    }
    if (!allowRecovery || !RECOVERY_RE.test(normalizeRecovery(code))) return null;
    let match = null;
    // Tous les codes restants sont comparés (durée indépendante de la position du bon code)
    for (const row of stmt.unusedCodes.all(userId)) {
      if (recoveryMatches(code, row.code_hash) && !match) match = row;
    }
    if (!match || Number(stmt.useCode.run(Date.now(), match.id).changes) !== 1) return null;
    return { method: 'recovery', recoveryCodesLeft: recoveryCodesLeft(userId) };
  }

  /** Vérifie le premier code d'un secret proposé (configuration) ; retourne le pas de temps ou null. */
  const verifySetupCode = (secret, code) => verifyTotp(secret, code);

  /** Remplace les codes de secours du compte ; retourne les codes en clair (à afficher une seule fois). */
  function replaceRecoveryCodes(userId) {
    const codes = Array.from({ length: RECOVERY_COUNT }, newRecoveryCode);
    const now = Date.now();
    stmt.deleteCodes.run(userId);
    for (const c of codes) stmt.insertCode.run(userId, hashRecovery(c), now);
    return codes;
  }

  const regenerateRecoveryCodes = (userId) => transaction(db, () => replaceRecoveryCodes(userId));

  /** Active la 2FA avec ce secret (step : pas du code de confirmation, déjà consommé). Retourne les codes de secours. */
  function enable(userId, secret, step) {
    return transaction(db, () => {
      stmt.enable.run(secret, step, userId);
      return replaceRecoveryCodes(userId);
    });
  }

  function recoveryCodesLeft(userId) {
    return stmt.countCodes.get(userId).n;
  }

  function status(userId) {
    const u = stmt.user.get(userId);
    return { enabled: u?.totp_enabled === 1, recoveryCodesLeft: u ? recoveryCodesLeft(userId) : 0 };
  }

  function reset(userId) {
    dropUserChallenges(userId);
    return resetTwoFactor(db, userId);
  }

  const timer = setInterval(() => purgeChallenges(), 60 * 1000);
  timer.unref();

  return {
    createChallenge, getChallenge, failChallenge, dropChallenge, dropUserChallenges,
    proposeSecret, verifyCode, verifySetupCode, enable, regenerateRecoveryCodes, recoveryCodesLeft, status, reset,
    close: () => clearInterval(timer),
  };
}

module.exports = {
  createTwoFactor, resetTwoFactor, newRecoveryCode, hashRecovery, recoveryMatches, normalizeRecovery,
  CHALLENGE_TTL_MS, RECOVERY_COUNT,
};
