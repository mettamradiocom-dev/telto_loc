# MAirTrack

Serveur de géolocalisation pour trackers **Teltonika FMM920** (et autres FMx compatibles), avec interface web.

- Réception des données **TCP** et **UDP**
- Codecs **8**, **8 Extended**, **16** (données AVL) et **12** (commandes GPRS)
- Choix du transport et du codec **par matériel**, avec refus des connexions non conformes
- Carte **OpenStreetMap / Leaflet** en **temps réel** (WebSocket)
- **Historique** des trajets avec relecture, statistiques et **export CSV**
- Affichage des **éléments IO** : contact, mouvement, tensions, signal GSM, odomètre…
- **Commandes** à distance (`getgps`, `getinfo`, `setdigout`, `cpureset`…) avec suivi des réponses
- **Multi-utilisateurs** : un administrateur, et des utilisateurs à permissions cochables avec accès par tracker
- Interface web en **HTTP et HTTPS** (certificat auto-signé généré automatiquement, ou certificat Let's Encrypt)
- Base **SQLite** intégrée (aucun serveur de base de données à installer)

## Installation

Prérequis : **Node.js 22.13 ou plus récent**.

```bash
npm install
```

```bash
npm start
```

**Sous Windows**, le plus simple : double-cliquer sur **`demarrer.cmd`**. Le script vérifie Node.js,
installe les dépendances si besoin, lance le serveur et ouvre le navigateur (sur l'adresse HTTPS). Équivalent en ligne de
commande (options `-Install` pour réinstaller les dépendances, `-NoBrowser` pour ne pas ouvrir le navigateur) :

```bash
powershell -ExecutionPolicy Bypass -File scripts\start.ps1
```

Les réglages se font dans un fichier `.env` à la racine (copier `.env.example`), lu automatiquement.

Au premier démarrage, un compte `admin` est créé et son mot de passe est affiché dans la console
(ou fixé via `ADMIN_PASSWORD`). Interface : `http://<serveur>:8080` et `https://<serveur>:8443`
(voir la section [HTTPS](#https)).

Ports par défaut :

| Usage | Port |
|---|---|
| Interface web / API, HTTP | 8080/tcp |
| Interface web / API, HTTPS | 8443/tcp |
| Réception Teltonika TCP | 5027/tcp |
| Réception Teltonika UDP | 5027/udp |

Les ports 5027 TCP et UDP doivent être ouverts sur le pare-feu / redirigés depuis la box vers le serveur.
Le port 8443 TCP doit l'être aussi pour accéder à l'interface en HTTPS (le port 8080 l'est pour le HTTP).

Sous Windows, double-cliquer sur **`ouvrir-ports.cmd`** ouvre dans le pare-feu tous les ports du `.env` (8080, 8443 HTTPS, 5027 TCP et UDP) :
le fichier demande les droits administrateur (fenêtre UAC) et se relance élevé si besoin.

### Mot de passe perdu

Sous Windows, double-cliquer sur **`reinitialiser-mot-de-passe.cmd`** ; sinon :

```bash
npm run reset-password
```

Un nouveau mot de passe est généré pour `admin` (le compte est recréé s'il n'existe plus). Variantes :
`npm run reset-password -- admin MonNouveauMotDePasse` pour le choisir, `npm run reset-password -- --list`
pour lister les comptes. `ADMIN_PASSWORD` n'est utilisé qu'au tout premier démarrage.

### Vérifier et ouvrir les ports

Linux :

```bash
sudo ./scripts/check-ports.sh
```

```bash
sudo ./scripts/open-ports.sh
```

`check-ports.sh` vérifie que les ports sont en écoute, autorisés par le pare-feu (ufw, firewalld ou
iptables) et joignables ; ajouter une adresse en argument pour tester depuis l'extérieur
(`./scripts/check-ports.sh gps.mondomaine.fr`). `open-ports.sh --dry-run` affiche les commandes sans
rien modifier.

Windows (PowerShell en administrateur pour l'ouverture) :

```bash
powershell -ExecutionPolicy Bypass -File scripts\check-ports.ps1
```

```bash
powershell -ExecutionPolicy Bypass -File scripts\open-ports.ps1
```

Ou, plus simple, double-cliquer sur **`ouvrir-ports.cmd`** (voir ci-dessus, il ouvre les mêmes ports et demande les droits administrateur).

Les ports sont lus dans `.env` (y compris le port HTTPS 8443, si HTTPS est activé). Derrière une box ou chez un
hébergeur cloud, il faut en plus rediriger / autoriser ces ports dans leur interface.

### Docker

```bash
docker build -t mairtrack .
```

```bash
docker run -d --name mairtrack -p 8080:8080 -p 8443:8443 -p 5027:5027/tcp -p 5027:5027/udp -v telto_data:/data -e PUBLIC_HOST=gps.mondomaine.fr mairtrack
```

### Configuration

Toutes les options sont des variables d'environnement, listées dans [`.env.example`](.env.example).
Copier ce fichier en `.env` à la racine : il est chargé au démarrage (les variables déjà définies restent prioritaires)
(ports, adresse publique, durée de conservation de l'historique, délais…).

En production, soit utiliser le HTTPS intégré (section ci-dessous), soit placer l'interface web derrière un
reverse proxy HTTPS (Nginx, Caddy, Traefik) et définir `SECURE_COOKIES=true`. Le proxy doit transmettre les
WebSocket (`/ws`).

## HTTPS

L'interface est servie en **HTTP** (`HTTP_PORT`, 8080 par défaut) **et en HTTPS** (`HTTPS_PORT`, 8443 par défaut)
en parallèle, sans redirection : HTTP reste donc accessible. Les trackers Teltonika ne sont pas concernés
(TCP/UDP 5027 inchangés).

Variables (dans `.env`) :

| Variable | Défaut | Rôle |
|---|---|---|
| `HTTPS_ENABLED` | `true` | Active le HTTPS |
| `HTTPS_HOST` | valeur de `HTTP_HOST` | Adresse d'écoute du HTTPS |
| `HTTPS_PORT` | `8443` | Port du HTTPS |
| `HTTPS_CERT` | vide | Chemin du certificat PEM (chaîne complète) |
| `HTTPS_KEY` | vide | Chemin de la clé privée PEM |

Un chemin relatif est résolu depuis la racine du projet.

### Certificat auto-signé (par défaut)

Si `HTTPS_CERT` et `HTTPS_KEY` sont vides, un certificat auto-signé est généré au premier démarrage dans
`certs/` à côté de la base (`data/certs/` par défaut) : fichiers `selfsigned-cert.pem` et `selfsigned-key.pem`, clé ECDSA P-256. Il couvre `localhost`, `127.0.0.1`, le nom de la machine et `PUBLIC_HOST`, et est valable environ
825 jours. Il est regénéré s'il est expiré ou si `PUBLIC_HOST` change. Pour forcer la regénération, supprimer
le dossier `certs/` (`data/certs/` par défaut) puis redémarrer.

- Le navigateur affiche un avertissement de sécurité : c'est normal, accepter l'exception.
- L'empreinte SHA-256 du certificat est affichée dans la console au démarrage ; la comparer à celle que
  propose le navigateur pour vérifier qu'il s'agit bien du serveur.

### Certificat Let's Encrypt

Avec un nom de domaine pointant vers le serveur, dans `.env` :

```
HTTPS_CERT=/etc/letsencrypt/live/gps.mondomaine.fr/fullchain.pem
HTTPS_KEY=/etc/letsencrypt/live/gps.mondomaine.fr/privkey.pem
```

L'utilisateur qui lance le serveur doit avoir le droit de lire ces deux fichiers (sous `/etc/letsencrypt`, en
général root uniquement : voir les droits du dossier `live/` et `archive/`). Les fichiers sont relus
automatiquement lors d'un renouvellement, sans redémarrer le serveur.

### Dépannage

- **Certificat fourni invalide** (fichier introuvable, illisible ou mauvais format) : le HTTPS est désactivé
  avec un message d'erreur dans la console ; HTTP et les trackers continuent de fonctionner.
- **Cookie de session** : en HTTPS, le cookie s'appelle `__Host-tl_session` (Secure, HttpOnly) ; en HTTP, il s'appelle
  `tl_session`. Les deux coexistent : on peut se connecter en HTTPS et en HTTP, et passer de l'un à l'autre sans
  se reconnecter. Avec `SECURE_COOKIES=true` (reverse proxy), `tl_session` est aussi marqué `Secure`.
- **Temps réel** : sur la page HTTPS, le WebSocket passe en `wss://` automatiquement.
- **Pas de HSTS** : le navigateur ne mémorise pas l'obligation d'HTTPS, HTTP reste actif.
- **Port 8443 injoignable** : vérifier le pare-feu, la redirection de port sur la box ou l'hyperviseur
  (Proxmox, pare-feu du conteneur), puis `scripts/check-ports.sh` (ou `check-ports.ps1`), qui vérifie aussi ce port.
- **Reverse proxy** : si HTTPS est déjà terminé par un proxy, laisser `HTTPS_ENABLED=false` (ou ne pas exposer
  le port 8443) et garder `SECURE_COOKIES=true`.

## Mise en service d'un FMM920

1. Dans **Teltonika Configurator** → **GPRS** : APN de la carte SIM, puis **Server Settings** :
   Domain = adresse publique du serveur, Port = `5027`, Protocol = `TCP` ou `UDP`.
2. **System → Data Protocol** : `Codec 8` ou `Codec 8 Extended`.
3. Dans l'interface, **Matériels → Ajouter un matériel** : nom, IMEI (15 chiffres),
   **même transport et même codec** que dans le boîtier.

Un boîtier qui se connecte sans être enregistré, désactivé, ou avec un autre transport que celui de sa
fiche, est refusé et apparaît dans la page **Connexions** (bouton « Ajouter » pour l'enregistrer en un clic).

### Page Connexions (permission « Connexions » ou administrateur)

Journal en direct de tout ce qui arrive sur les ports Teltonika sans aboutir : connexion vide, chiffrement
TLS, requête HTTP, données sans IMEI, IMEI inconnu, matériel désactivé, mauvais protocole, CRC invalide,
erreur de décodage, datagramme UDP invalide. Les tentatives identiques (même adresse, même cause) sont
regroupées avec un compteur, avec les premiers octets reçus pour le diagnostic. Filtres par période,
transport et cause ; conservation `FAILURE_RETENTION_DAYS` (30 jours par défaut, 5 000 lignes max.).
Une connexion TCP qui n'envoie pas son IMEI dans les 30 s est fermée.
Si le codec reçu diffère de celui de la fiche, les données sont tout de même décodées et un ⚠ est affiché.

Configuration à distance par SMS (deux espaces au début si aucun identifiant SMS n'est défini) :

```
  setparam 2004:gps.mondomaine.fr;2005:5027;2006:0
```

(`2006` : 0 = TCP, 1 = UDP)

## Utilisateurs, rôles et permissions

Deux rôles :

- **Administrateur** : tous les droits, sur tous les trackers. Seul à gérer les utilisateurs (page **Utilisateurs**).
- **Utilisateur** : lecture seule (carte, historique, IO, export CSV) sur les trackers auxquels il a accès,
  plus les permissions cochées par l'administrateur :

| Permission | Effet |
|---|---|
| Modifier les matériels (`edit_devices`) | Modifier la fiche des matériels accessibles |
| Envoyer des commandes (`send_commands`) | Envoyer et annuler des commandes Codec 12, y compris l'envoi répété |
| Gérer les matériels (`manage_devices`) | Ajouter et supprimer des matériels. Un matériel créé par un utilisateur qui n'a pas accès à tous les trackers lui est automatiquement attribué |
| Voir les connexions (`view_failures`) | Page Connexions (journal des échecs) |
| Tous les matériels (`all_devices`) | Accès à tous les trackers, y compris ceux ajoutés plus tard. Sinon, seuls les trackers choisis par l'administrateur sont accessibles |

Un tracker auquel l'utilisateur n'a pas accès renvoie `404`. Le temps réel (WebSocket) est filtré par
utilisateur. Les modifications de droits par l'administrateur s'appliquent tout de suite, sans reconnexion.

### Créer un utilisateur

Page **Utilisateurs** (administrateur) → **+ Ajouter un utilisateur** :

1. identifiant et mot de passe initial ;
2. rôle : **Administrateur** ou **Utilisateur** ;
3. pour un utilisateur, cocher les permissions voulues ;
4. accès aux trackers : **Tous les matériels**, ou cocher la liste des trackers autorisés.

Un administrateur peut modifier ces réglages à tout moment. Il doit rester au moins un administrateur.

Vérifier les comptes en console : `npm run reset-password -- --list` affiche le rôle, les permissions et les
trackers accessibles de chaque compte.

### Migration depuis l'ancien modèle

Au démarrage, une ancienne base est convertie automatiquement :

| Ancien rôle | Nouveau rôle |
|---|---|
| `admin` | Administrateur |
| `operator` (opérateur) | Utilisateur, avec toutes les permissions et tous les trackers |
| `viewer` (lecteur) | Utilisateur en lecture seule, sur tous les trackers |

## Commandes (Codec 12)

- **TCP** : la commande est envoyée immédiatement si le boîtier est connecté, sinon à sa prochaine connexion.
- **UDP** : la commande est envoyée juste après l'accusé de la prochaine transmission du boîtier.

Les commandes sont transmises une par une ; sans réponse au bout de `COMMAND_TIMEOUT_SECONDS`,
elles passent en « Sans réponse ».

### Envoi répété d'une commande

Sur la carte, cliquer sur un matériel → onglet **Commandes** → bloc **Répéter automatiquement**
(réservé aux administrateurs et aux utilisateurs ayant la permission « Envoyer des commandes »).

- **Commande** : `getrecord` (par défaut) ou `getgps`.
- **Intervalle** : 30 s, 1 min (par défaut), 2 min ou 5 min.

Cocher la case lance un premier envoi immédiat, puis un compteur affiche le nombre d'envois et le délai
avant le prochain.

| Commande | Effet |
|---|---|
| `getrecord` | Le boîtier envoie immédiatement un enregistrement de position, stocké et affiché sur la carte. C'est la commande à utiliser pour tester l'actualisation de la carte. |
| `getgps` | Le boîtier répond par du texte (ex. `GPS:1 Sat:10 Lat:… Long:…`) visible dans l'historique des commandes. La carte ne bouge pas. |

La répétition tourne dans le navigateur, et non sur le serveur. Elle s'arrête si l'on décoche la case, si
l'on change de matériel, si l'on ferme le panneau ou si l'on quitte la page. Si la commande précédente n'a
pas encore de réponse, l'envoi est sauté (pas d'empilement) et le compteur l'indique. Si le boîtier n'est
pas connecté, un ⚠ l'indique et la commande attend sa prochaine connexion.

Dépannage : si la position ne change pas, vérifier la réponse de `getgps`. `GPS:0 Sat:0` signifie qu'aucun
satellite n'est capté (boîtier à l'intérieur ou juste allumé) : le placer à l'extérieur, ciel dégagé,
pendant quelques minutes.

Sans boîtier, le simulateur (ci-dessous) envoie une position lorsqu'il reçoit `getrecord`.

## Simulateur

Pour tester sans boîtier physique :

```bash
npm run simulate -- --imei 356307042441013 --transport tcp --codec 8E --interval 5
```

Options : `--host`, `--port`, `--transport tcp|udp`, `--codec 8|8E|16`, `--imei`, `--interval` (s),
`--records` (enregistrements par envoi), `--lat`, `--lng`, `--count`. Le simulateur répond aussi aux commandes.

## Tests

```bash
npm test
```

Les tests sont dans `test/codec.test.js` (décodage des trames d'exemple de la documentation officielle
Teltonika : Codec 8, 8E, 16, 12, UDP), `test/integration.test.js` (chaîne complète : API, réception TCP/UDP,
commandes, refus de protocole) `test/permissions.test.js` (rôles, permissions et accès par tracker) et `test/https.test.js` (HTTPS : génération
et chargement des certificats, HTTP et HTTPS en parallèle). Au total, 19 tests.

## API REST (résumé)

Authentification par cookie de session (`POST /api/auth/login`).

| Méthode | Route | Accès |
|---|---|---|
| GET | `/api/devices` | Authentifié (trackers accessibles) |
| GET | `/api/devices/:id` | Tracker accessible (sinon 404) |
| POST | `/api/devices` | Permission `manage_devices` |
| PUT | `/api/devices/:id` | Permission `edit_devices` |
| DELETE | `/api/devices/:id` | Permission `manage_devices` |
| GET | `/api/devices/:id/positions?from=&to=` | Tracker accessible |
| GET | `/api/devices/:id/positions.csv?from=&to=` | Tracker accessible |
| GET | `/api/devices/:id/commands` | Tracker accessible |
| POST | `/api/devices/:id/commands` | Permission `send_commands` |
| DELETE | `/api/devices/:id/commands/:cmdId` | Permission `send_commands` |
| GET / DELETE | `/api/connection-failures?hours=&kind=&transport=` | Permission `view_failures` |
| GET / POST / PUT / DELETE | `/api/users` | Administrateur |
| GET | `/api/server` | Authentifié |

Temps réel : WebSocket `/ws` (messages `device`, `command`, `snapshot`, `deviceDeleted`, `failure`).

## Structure

```
src/
  index.js              démarrage HTTP + WebSocket + récepteurs
  api.js                API REST
  auth.js               sessions, mots de passe (scrypt), rôles, permissions et accès par tracker
  db.js                 schéma SQLite
  deviceManager.js      stockage des positions, file de commandes, état des liaisons
  failureLog.js         journal des connexions échouées
  teltonika/
    codec.js            décodage/encodage Codec 8, 8E, 16, 12 (TCP et UDP)
    crc.js              CRC-16/IBM
    ioElements.js       dictionnaire des IO FMM920
    tcpServer.js        récepteur TCP
    udpServer.js        récepteur UDP
  tls/                  certificats HTTPS (chargement, génération auto-signée)
public/                 interface web (HTML/CSS/JS, Leaflet)
scripts/simulator.js    simulateur de boîtier
test/                   tests (dont https.test.js)
```
