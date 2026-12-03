#!/usr/bin/env node
'use strict';

/**
 * Réinitialise le mot de passe d'un utilisateur (ou recrée le compte admin).
 *
 *   node scripts/reset-password.js                       admin, mot de passe généré
 *   node scripts/reset-password.js admin MonNouveauMdp   mot de passe choisi
 *   node scripts/reset-password.js --list                liste des comptes (rôle, permissions, accès)
 *
 * Fonctionne même si le serveur est lancé. Les sessions de l'utilisateur sont fermées.
 */

const crypto = require('node:crypto');
const config = require('../src/config');
const { openDatabase } = require('../src/db');
const { hashPassword, storedPermissions, PERMISSIONS } = require('../src/auth');

const PERM_LABEL = {
  edit_devices: 'modification', send_commands: 'commandes', manage_devices: 'ajout/suppression',
  view_failures: 'connexions', all_devices: 'tous les trackers',
};
const ROLE_LABEL = { admin: 'admin', user: 'utilisateur' };

const [first, second] = process.argv.slice(2);
const db = openDatabase(config.dbPath);

console.log(`Base de données : ${config.dbPath}`);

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
  }
  process.exit(0);
}

const username = first || config.adminUsername || 'admin';
const password = second || crypto.randomBytes(9).toString('base64url');
if (password.length < 8) {
  console.error('Le mot de passe doit faire au moins 8 caractères.');
  process.exit(1);
}

const user = db.prepare('SELECT id, role FROM users WHERE username = ?').get(username);
if (user) {
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(password), user.id);
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(user.id);
  console.log(`Mot de passe de « ${username} » (${ROLE_LABEL[user.role] || user.role}) réinitialisé.`);
} else {
  db.prepare("INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, 'admin', ?)")
    .run(username, hashPassword(password), Date.now());
  console.log(`Compte « ${username} » inexistant : créé avec le rôle administrateur.`);
}
console.log('');
console.log(`  Identifiant  : ${username}`);
console.log(`  Mot de passe : ${password}`);
console.log('');
if (!second) console.log('Pensez à le changer dans Paramètres → Mon mot de passe.');
db.close();
