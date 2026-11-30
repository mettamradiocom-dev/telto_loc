#!/usr/bin/env node
'use strict';

/**
 * Réinitialise le mot de passe d'un utilisateur (ou recrée le compte admin).
 *
 *   node scripts/reset-password.js                       admin, mot de passe généré
 *   node scripts/reset-password.js admin MonNouveauMdp   mot de passe choisi
 *   node scripts/reset-password.js --list                liste des comptes
 *
 * Fonctionne même si le serveur est lancé. Les sessions de l'utilisateur sont fermées.
 */

const crypto = require('node:crypto');
const config = require('../src/config');
const { openDatabase } = require('../src/db');
const { hashPassword } = require('../src/auth');

const [first, second] = process.argv.slice(2);
const db = openDatabase(config.dbPath);

console.log(`Base de données : ${config.dbPath}`);

if (first === '--list') {
  const users = db.prepare('SELECT username, role, last_login FROM users ORDER BY username').all();
  if (!users.length) console.log('Aucun compte.');
  for (const u of users) {
    console.log(`  ${u.username.padEnd(20)} ${u.role.padEnd(9)} dernière connexion : ${u.last_login ? new Date(u.last_login).toLocaleString('fr-FR') : 'jamais'}`);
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
  console.log(`Mot de passe de « ${username} » (${user.role}) réinitialisé.`);
} else {
  db.prepare('INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)')
    .run(username, hashPassword(password), 'admin', Date.now());
  console.log(`Compte « ${username} » inexistant : créé avec le rôle administrateur.`);
}
console.log('');
console.log(`  Identifiant  : ${username}`);
console.log(`  Mot de passe : ${password}`);
console.log('');
if (!second) console.log('Pensez à le changer dans Paramètres → Mon mot de passe.');
db.close();
