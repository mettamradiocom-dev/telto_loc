#!/usr/bin/env node
'use strict';

/**
 * Réinitialise le mot de passe d'un utilisateur (ou recrée le compte admin).
 *
 *   node scripts/reset-password.js                       admin, mot de passe généré
 *   node scripts/reset-password.js admin MonNouveauMdp   mot de passe choisi
 *   node scripts/reset-password.js --list                liste des comptes (rôle, permissions, accès, 2FA, blocage)
 *   node scripts/reset-password.js --reset-2fa jean      désactive la double authentification de « jean »
 *                                                        (à reconfigurer à sa prochaine connexion)
 *   node scripts/reset-password.js --unlock jean         lève le blocage après trop d'essais de connexion
 *                                                        (compte, ou adresse IP : --unlock 203.0.113.7)
 *   node scripts/reset-password.js admin MonMdp --reset-2fa   mot de passe ET double authentification
 *
 * Fonctionne même si le serveur est lancé. Les sessions de l'utilisateur sont fermées.
 * La réinitialisation du mot de passe ne touche pas à la double authentification (2FA) : elle reste
 * active, sauf avec l'option --reset-2fa.
 */

const crypto = require('node:crypto');
const config = require('../src/config');
const { openDatabase } = require('../src/db');
const { hashPassword, storedPermissions, PERMISSIONS } = require('../src/auth');
const { resetTwoFactor } = require('../src/twoFactor');
const { unlockLogin, normUser } = require('../src/loginGuard');

const PERM_LABEL = {
  edit_devices: 'modification', send_commands: 'commandes', manage_devices: 'ajout/suppression',
  view_failures: 'connexions', all_devices: 'tous les trackers',
};
const ROLE_LABEL = { admin: 'admin', user: 'utilisateur' };

// Options --reset-2fa / --unlock : avec un identifiant seul, action seule ; placées après
// « identifiant mot de passe », elles s'ajoutent à la réinitialisation du mot de passe.
const args = process.argv.slice(2);
const flags = new Set(args.filter((a) => a === '--reset-2fa' || a === '--unlock'));
const positional = args.filter((a) => !flags.has(a));
const [first, second] = positional;
const db = openDatabase(config.dbPath);

console.log(`Base de données : ${config.dbPath}`);

const userByName = (name) => db.prepare('SELECT id, username, role, totp_enabled FROM users WHERE username = ?').get(name);
const lockOf = (name) => db.prepare('SELECT locked_until FROM login_attempts WHERE key = ? AND locked_until > ?')
  .get(`user:${normUser(name)}`, Date.now())?.locked_until || null;

function doResetTwoFactor(name) {
  const user = userByName(name);
  if (!user) {
    console.error(`Compte « ${name} » introuvable (voir --list).`);
    process.exit(1);
  }
  resetTwoFactor(db, user.id); // secret et codes de secours supprimés, sessions fermées
  console.log(`Double authentification de « ${user.username} » réinitialisée : à reconfigurer à la prochaine connexion.`);
}

function doUnlock(name) {
  const n = unlockLogin(db, { username: name, ip: name });
  console.log(n ? `Blocage de connexion levé pour « ${name} ».` : `Aucun blocage en cours pour « ${name} ».`);
}

// Action seule sur un compte : --reset-2fa <utilisateur> / --unlock <utilisateur|adresse IP>
if (flags.size && positional.length === 1) {
  if (flags.has('--reset-2fa')) doResetTwoFactor(first);
  if (flags.has('--unlock')) doUnlock(first);
  db.close();
  process.exit(0);
}
if (flags.size && !positional.length) {
  console.error('Préciser le compte, ex. : --reset-2fa jean  ou  --unlock jean');
  process.exit(1);
}

if (first === '--list') {
  const users = db.prepare(`SELECT u.*, (SELECT COUNT(*) FROM user_devices d WHERE d.user_id = u.id) AS n_devices
    FROM users u ORDER BY username`).all();
  if (!users.length) console.log('Aucun compte.');
  for (const u of users) {
    const perms = storedPermissions(u);
    let rights;
    if (u.role === 'admin') rights = 'tous les droits';
    else {
      const list = PERMISSIONS.filter((p) => p !== 'all_devices' && perms[p]).map((p) => PERM_LABEL[p]);
      rights = `${list.length ? list.join(', ') : 'lecture seule'} ; ${perms.all_devices ? 'tous les trackers' : `${u.n_devices} tracker(s)`}`;
    }
    console.log(`  ${u.username.padEnd(20)} ${ROLE_LABEL[u.role].padEnd(12)} ${rights}`);
    console.log(`  ${''.padEnd(20)} ${''.padEnd(12)} dernière connexion : ${u.last_login ? new Date(u.last_login).toLocaleString('fr-FR') : 'jamais'}`);
    const lock = lockOf(u.username);
    console.log(`  ${''.padEnd(20)} ${''.padEnd(12)} double authentification : ${u.totp_enabled === 1 ? 'activée' : 'à configurer (prochaine connexion)'}`
      + (lock ? ` ; BLOQUÉ jusqu'à ${new Date(lock).toLocaleTimeString('fr-FR')} (--unlock ${u.username})` : ''));
  }
  process.exit(0);
}

const username = first || config.adminUsername || 'admin';
const password = second || crypto.randomBytes(9).toString('base64url');
if (password.length < 8) {
  console.error('Le mot de passe doit faire au moins 8 caractères.');
  process.exit(1);
}

const user = userByName(username);
if (user) {
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(password), user.id);
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(user.id);
  console.log(`Mot de passe de « ${username} » (${ROLE_LABEL[user.role] || user.role}) réinitialisé.`);
  if (flags.has('--reset-2fa')) doResetTwoFactor(username);
  else if (user.totp_enabled === 1) {
    console.log('La double authentification reste active : le code de l\'application (ou un code de secours) sera demandé.');
    console.log(`Téléphone perdu ? Ajouter --reset-2fa :  npm run reset-password -- ${username} <mot de passe> --reset-2fa`);
  } else console.log('Double authentification à configurer à la prochaine connexion.');
  if (flags.has('--unlock') || lockOf(username)) doUnlock(username);
} else {
  db.prepare("INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, 'admin', ?)")
    .run(username, hashPassword(password), Date.now());
  console.log(`Compte « ${username} » inexistant : créé avec le rôle administrateur.`);
  console.log('Double authentification à configurer à la première connexion.');
}
console.log('');
console.log(`  Identifiant  : ${username}`);
console.log(`  Mot de passe : ${password}`);
console.log('');
if (!second) console.log('Pensez à le changer dans Paramètres → Mon mot de passe.');
db.close();
