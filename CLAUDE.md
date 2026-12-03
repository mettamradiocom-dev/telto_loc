# CLAUDE.md

Instructions lues automatiquement au début de chaque session sur ce projet.

## Règles de travail (obligatoires)

### Questions avant chaque tâche

Pour CHAQUE tâche demandée par l'utilisateur, même courte, poser d'abord des questions de cadrage avec
l'outil AskUserQuestion (1 à 4 questions, avec des options et une option recommandée) avant tout travail.
Ne commencer qu'après les réponses.

### Agents

Chaque tâche est confiée à des agents (outil Agent). Découper la tâche en sous-tâches indépendantes et
lancer plusieurs agents en parallèle (dans un même message). Dimensionner chaque agent selon sa sous-tâche,
en fixant le modèle et l'effort :

| Sous-tâche | Modèle | Effort |
|---|---|---|
| Simple : documentation, texte, petite correction ciblée, recherche de fichiers | haiku | low |
| Standard : fonctionnalité d'interface ou d'API, tests, scripts | sonnet | medium |
| Complexe : protocole Teltonika (codec, trames, CRC), sécurité/authentification, base de données et migrations, architecture | opus | high |

Chaque brief d'agent doit être autonome : objectif, fichiers concernés, contraintes (ne pas commiter,
fichiers à ne pas toucher si un autre agent y travaille), critère de fin.

### Contrôle après les agents

Relire leurs modifications (`git diff`), lancer `npm test`, vérifier dans le navigateur (Playwright) pour
tout changement d'interface, corriger si besoin, puis commiter et pousser sur la branche de développement.
Signaler honnêtement à l'utilisateur ce qui n'a pas pu être testé.

### Langue

Répondre à l'utilisateur en français.

## Projet

MAirTrack : serveur Node.js (>= 22.13) qui reçoit les données des trackers Teltonika FMM920 en TCP et UDP
(Codec 8, 8E, 16 et commandes Codec 12). Il fournit une interface web : carte temps réel (WebSocket),
historique, matériels, page Connexions (échecs de connexion), administrateur et utilisateurs à permissions cochables (edit_devices, send_commands, manage_devices, view_failures, all_devices) avec accès par tracker.
Interface servie en HTTP (8080) et HTTPS (8443, en parallèle, sans redirection ; certificat auto-signé généré ou Let's Encrypt via `HTTPS_CERT`/`HTTPS_KEY`).
Connexion : double authentification TOTP obligatoire pour tous les comptes (codes de secours), limite d'essais
(blocage compte et IP), déconnexion automatique (onglet fermé, inactivité). Détails : voir la section « Sécurité ».
Stack : Express, ws, base `node:sqlite` intégrée, Leaflet servi localement. Détails : voir `README.md`.

## Commandes

- Installation : `npm install` ; configuration : copier `.env.example` en `.env`.
- Lancement : `npm start` ; sous Windows `demarrer.cmd` (appelle `scripts/start.ps1`, options `-Install`, `-NoBrowser`).
- Tests : `npm test` (51 tests : `codec`, `integration`, `permissions`, `https`, `qr`, `totp`, `twofactor`, `session-timeout`, `.test.js` dans `test/`).
- Simulateur de boîtier : `npm run simulate -- --imei 356307042441013 --transport tcp --codec 8E --interval 5`
  (options : `--host --port --transport tcp|udp --codec 8|8E|16 --imei --interval --records --lat --lng --count`).
- Mot de passe perdu : `npm run reset-password` (ou `-- admin MonMdp`, `-- --list`, `-- --reset-2fa <compte>`,
  `-- --unlock <compte|IP>`) ; sous Windows `reinitialiser-mot-de-passe.cmd` (transmet ses arguments).
- Ports : `scripts/check-ports.sh` / `check-ports.ps1` (vérification) ; `sudo scripts/open-ports.sh`
  (option `--dry-run`) / `open-ports.ps1` (ouverture pare-feu). Sous Windows, double-clic sur `ouvrir-ports.cmd`
  (demande les droits administrateur, ouvre tous les ports du `.env` dont 8443). Ports lus dans `.env`.

## Architecture

- `src/index.js` : démarrage HTTP + HTTPS + WebSocket (`/ws`) + récepteurs TCP/UDP.
- `src/tls/` : certificats HTTPS (chargement PEM, génération auto-signée dans `certs/` à côté de la base, soit `data/certs/` par défaut).
- `src/config.js` : charge `.env` et expose la configuration.
- `src/db.js` : ouverture SQLite et schéma (migrations).
- `src/api.js` : API REST (routes, contrôle des rôles).
- `src/auth.js` : sessions, mots de passe (scrypt), rôles (admin / user), permissions et accès par tracker.
- `src/deviceManager.js` : stockage des positions, file de commandes, état des liaisons.
- `src/failureLog.js` : journal des connexions échouées (regroupement, rétention).
- `src/totp.js` : TOTP (RFC 6238), secret base32, anti-rejeu par pas de temps.
- `src/twoFactor.js` : double authentification (challenges de connexion, codes de secours hachés).
- `src/loginGuard.js` : limite des essais de connexion par compte et par IP (table `login_attempts`).
- `src/sessionTimeout.js` : déconnexion automatique (fermeture de page, inactivité).
- `src/teltonika/codec.js` : décodage/encodage Codec 8, 8E, 16, 12 (TCP et UDP).
- `src/teltonika/crc.js` : CRC-16/IBM.
- `src/teltonika/ioElements.js` : dictionnaire des éléments IO du FMM920.
- `src/teltonika/tcpServer.js` : récepteur TCP (IMEI, trames, pings, commandes).
- `src/teltonika/udpServer.js` : récepteur UDP.
- `public/index.html`, `public/css/style.css`, `public/js/app.js` : interface web (carte Leaflet, historique,
  matériels, commandes, Connexions, utilisateurs).
- `public/js/qr.js` : générateur de QR code sans dépendance (configuration de la 2FA).
- `scripts/` : `simulator.js`, `reset-password.js`, `start.ps1`, scripts de ports.
- `test/` : tests `node:test` (codec sur trames officielles, chaîne complète API/TCP/UDP, 2FA, limite d'essais, déconnexion)
  et `test/helpers/login.js` (connexion complète pour les tests).

## Points d'attention Teltonika

- Un FMM920 envoie toujours son IMEI (2 octets de longueur + 15 chiffres) dès la connexion TCP ; une
  connexion fermée sans données n'est pas un boîtier (sonde, test de port).
- En attente, le boîtier envoie des octets 0xFF (« ping ») entre les trames TCP : ils doivent être ignorés
  (géré dans `src/teltonika/tcpServer.js`), sinon la connexion est coupée et la trame suivante perdue.
- La réponse `GPS:0 Sat:0` à `getgps` signifie aucun satellite, pas un bug.
- Les trames d'exemple officielles Teltonika servent de référence dans `test/codec.test.js` : toute
  modification du codec doit garder ces tests verts.
- Transport (TCP/UDP) imposé par la fiche matériel ; le codec reçu différent de la fiche est décodé mais signalé.
- Le `.env` est chargé par `src/config.js` ; un `DB_PATH` relatif est résolu depuis la racine du projet.

## Sécurité

- Les tests qui se connectent passent par `test/helpers/login.js` (mot de passe, puis configuration de la 2FA ou code
  TOTP calculé avec `src/totp.js`). Ne pas écrire de connexion directe qui contourne la 2FA.
- Ne pas désactiver l'anti-rejeu TOTP (`totp_last_step` en base, `verifyTotp` avec `lastStep`) : un code déjà accepté doit rester refusé.
- Les routes `/api` (sauf `/api/auth/login*` et `/api/auth/logout`) et le WebSocket `/ws` exigent une 2FA configurée
  (`requireTwoFactor` dans `src/api.js`, contrôle dans `src/index.js`).
- Les journaux de connexion ne contiennent jamais de mot de passe ni de code : seulement l'identifiant saisi et l'adresse.

## Mode d'emploi : envoi répété d'une commande

Onglet Commandes (permission envoyer des commandes) → case « Répéter automatiquement ».
- `getrecord` : le boîtier renvoie une position, visible sur la carte ; à utiliser pour tester l'actualisation.
- `getgps` : réponse texte seulement, pas de position sur la carte.
- Intervalles : 30 s, 1 min, 2 min, 5 min.
- La répétition tourne dans le navigateur (page ouverte) ; si la commande précédente n'a pas de réponse,
  l'envoi suivant est sauté (pas d'empilement).
- `GPS:0` dans la réponse = pas de satellites.

Détail : voir `README.md`.

## Conventions

- Textes d'interface et messages en français.
- JavaScript natif côté client, sans framework.
- Pas de nouvelle dépendance npm sans nécessité.
- Scripts PowerShell en ASCII seulement (compatibilité Windows PowerShell 5.1), fins de ligne CRLF
  (voir `.gitattributes` : `*.cmd` et `*.ps1` en CRLF, `*.sh` en LF).
- Ne jamais inclure d'identifiant de modèle d'IA dans les commits ou le code.
