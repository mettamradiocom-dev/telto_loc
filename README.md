# Telto Loc

Serveur de géolocalisation pour trackers **Teltonika FMM920** (et autres FMx compatibles), avec interface web.

- Réception des données **TCP** et **UDP**
- Codecs **8**, **8 Extended**, **16** (données AVL) et **12** (commandes GPRS)
- Choix du transport et du codec **par matériel**, avec refus des connexions non conformes
- Carte **OpenStreetMap / Leaflet** en **temps réel** (WebSocket)
- **Historique** des trajets avec relecture, statistiques et **export CSV**
- Affichage des **éléments IO** : contact, mouvement, tensions, signal GSM, odomètre…
- **Commandes** à distance (`getgps`, `getinfo`, `setdigout`, `cpureset`…) avec suivi des réponses
- **Multi-utilisateurs** avec rôles : Lecteur, Opérateur, Administrateur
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
installe les dépendances si besoin, lance le serveur et ouvre le navigateur. Équivalent en ligne de
commande (options `-Install` pour réinstaller les dépendances, `-NoBrowser` pour ne pas ouvrir le navigateur) :

```bash
powershell -ExecutionPolicy Bypass -File scripts\start.ps1
```

Les réglages se font dans un fichier `.env` à la racine (copier `.env.example`), lu automatiquement.

Au premier démarrage, un compte `admin` est créé et son mot de passe est affiché dans la console
(ou fixé via `ADMIN_PASSWORD`). Interface : `http://<serveur>:8080`.

Ports par défaut :

| Usage | Port |
|---|---|
| Interface web / API | 8080/tcp |
| Réception Teltonika TCP | 5027/tcp |
| Réception Teltonika UDP | 5027/udp |

Les ports 5027 TCP et UDP doivent être ouverts sur le pare-feu / redirigés depuis la box vers le serveur.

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

Les ports sont lus dans `.env`. Derrière une box ou chez un hébergeur cloud, il faut en plus
rediriger / autoriser ces ports dans leur interface.

### Docker

```bash
docker build -t telto-loc .
```

```bash
docker run -d --name telto-loc -p 8080:8080 -p 5027:5027/tcp -p 5027:5027/udp -v telto_data:/data -e PUBLIC_HOST=gps.mondomaine.fr telto-loc
```

### Configuration

Toutes les options sont des variables d'environnement, listées dans [`.env.example`](.env.example).
Copier ce fichier en `.env` à la racine : il est chargé au démarrage (les variables déjà définies restent prioritaires)
(ports, adresse publique, durée de conservation de l'historique, délais…).

En production, placer l'interface web derrière un reverse proxy HTTPS (Nginx, Caddy, Traefik) et
définir `SECURE_COOKIES=true`. Le proxy doit transmettre les WebSocket (`/ws`).

## Mise en service d'un FMM920

1. Dans **Teltonika Configurator** → **GPRS** : APN de la carte SIM, puis **Server Settings** :
   Domain = adresse publique du serveur, Port = `5027`, Protocol = `TCP` ou `UDP`.
2. **System → Data Protocol** : `Codec 8` ou `Codec 8 Extended`.
3. Dans l'interface, **Matériels → Ajouter un matériel** : nom, IMEI (15 chiffres),
   **même transport et même codec** que dans le boîtier.

Un boîtier qui se connecte sans être enregistré, désactivé, ou avec un autre transport que celui de sa
fiche, est refusé et apparaît dans la page **Connexions** (bouton « Ajouter » pour l'enregistrer en un clic).

### Page Connexions (opérateurs et administrateurs)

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

## Rôles

| Rôle | Carte, historique, IO | Matériels (ajout / modif.), commandes | Suppression matériels, utilisateurs |
|---|---|---|---|
| Lecteur | ✔ | | |
| Opérateur | ✔ | ✔ | |
| Administrateur | ✔ | ✔ | ✔ |

## Commandes (Codec 12)

- **TCP** : la commande est envoyée immédiatement si le boîtier est connecté, sinon à sa prochaine connexion.
- **UDP** : la commande est envoyée juste après l'accusé de la prochaine transmission du boîtier.

Les commandes sont transmises une par une ; sans réponse au bout de `COMMAND_TIMEOUT_SECONDS`,
elles passent en « Sans réponse ».

### Envoi répété d'une commande

Sur la carte, cliquer sur un matériel → onglet **Commandes** → bloc **Répéter automatiquement**
(réservé aux rôles Opérateur et Administrateur).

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

Les tests décodent les trames d'exemple de la documentation officielle Teltonika (Codec 8, 8E, 16, 12,
UDP) et vérifient toute la chaîne : API, réception TCP/UDP, commandes et refus de protocole.

## API REST (résumé)

Authentification par cookie de session (`POST /api/auth/login`).

| Méthode | Route | Rôle |
|---|---|---|
| GET | `/api/devices` | Lecteur |
| POST / PUT | `/api/devices`, `/api/devices/:id` | Opérateur |
| DELETE | `/api/devices/:id` | Admin |
| GET | `/api/devices/:id/positions?from=&to=` | Lecteur |
| GET | `/api/devices/:id/positions.csv?from=&to=` | Lecteur |
| GET / POST | `/api/devices/:id/commands` | Lecteur / Opérateur |
| GET / DELETE | `/api/connection-failures?hours=&kind=&transport=` | Opérateur |
| GET / POST / PUT / DELETE | `/api/users` | Admin |
| GET | `/api/server` | Lecteur |

Temps réel : WebSocket `/ws` (messages `device`, `command`, `snapshot`, `deviceDeleted`, `failure`).

## Structure

```
src/
  index.js              démarrage HTTP + WebSocket + récepteurs
  api.js                API REST
  auth.js               sessions, mots de passe (scrypt), rôles
  db.js                 schéma SQLite
  deviceManager.js      stockage des positions, file de commandes, état des liaisons
  failureLog.js         journal des connexions échouées
  teltonika/
    codec.js            décodage/encodage Codec 8, 8E, 16, 12 (TCP et UDP)
    crc.js              CRC-16/IBM
    ioElements.js       dictionnaire des IO FMM920
    tcpServer.js        récepteur TCP
    udpServer.js        récepteur UDP
public/                 interface web (HTML/CSS/JS, Leaflet)
scripts/simulator.js    simulateur de boîtier
test/                   tests
```
