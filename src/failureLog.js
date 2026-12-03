'use strict';

/**
 * Journal des connexions échouées (TCP et UDP).
 * Les tentatives identiques (même transport, adresse, type et IMEI) sont regroupées
 * sur une ligne avec un compteur, pour ne pas saturer la base en cas de sonde répétée.
 */

const KINDS = {
  empty: { label: 'Connexion vide', hint: 'Connexion ouverte puis fermée sans données : un FMM920 envoie toujours son IMEI. Sonde, test de port ou équipement intermédiaire.' },
  tls: { label: 'Chiffrement TLS', hint: 'Le boîtier chiffre en TLS : désactiver le TLS dans Configurator (GPRS → Server Settings).' },
  http: { label: 'Requête HTTP', hint: 'Navigateur ou robot qui interroge le port Teltonika.' },
  invalid_data: { label: 'Données invalides', hint: 'Données reçues qui ne commencent pas par un IMEI Teltonika.' },
  unknown_imei: { label: 'IMEI inconnu', hint: 'Boîtier Teltonika non enregistré : l\'ajouter dans Matériels.' },
  disabled: { label: 'Matériel désactivé', hint: 'Le matériel existe mais est désactivé dans sa fiche.' },
  transport_mismatch: { label: 'Mauvais protocole', hint: 'Le boîtier utilise un autre transport (TCP/UDP) que celui de sa fiche.' },
  crc: { label: 'CRC invalide', hint: 'Trame corrompue pendant le transfert ; le boîtier la renverra.' },
  decode_error: { label: 'Erreur de décodage', hint: 'Trame Teltonika illisible (codec non pris en charge ou données tronquées).' },
  udp_invalid: { label: 'Datagramme UDP invalide', hint: 'Datagramme reçu qui n\'est pas au format Teltonika UDP.' },
  // Interface web (transport « web ») : la colonne imei contient alors l'identifiant saisi
  login_failed: { label: 'Échec de connexion web', hint: 'Mot de passe ou code de vérification incorrect sur la page de connexion.' },
  login_locked: { label: 'Connexion bloquée', hint: 'Trop d\'échecs de connexion : compte et adresse bloqués temporairement. Un administrateur peut débloquer.' },
};

/** Types propres à l'interface web (identifiant de compte au lieu d'un IMEI). */
const WEB_KINDS = ['login_failed', 'login_locked'];

const normalizeAddress = (a) => String(a || '').replace(/^::ffff:/, '');

class FailureLog {
  constructor(db, log = console) {
    this.db = db;
    this.log = log;
    this.lastConsole = new Map();
    this.stmt = {
      upsert: db.prepare(`INSERT INTO connection_failures
          (transport, address, kind, imei, message, sample, last_port, first_seen, last_seen, attempts)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
        ON CONFLICT(transport, address, kind, imei) DO UPDATE SET
          message = excluded.message, sample = COALESCE(excluded.sample, sample),
          last_port = excluded.last_port, last_seen = excluded.last_seen, attempts = attempts + 1`),
      byKey: db.prepare(`SELECT * FROM connection_failures
        WHERE transport = ? AND address = ? AND kind = ? AND imei = ?`),
      deleteOne: db.prepare('DELETE FROM connection_failures WHERE id = ?'),
      deleteForImei: db.prepare(`DELETE FROM connection_failures WHERE imei = ?
        AND kind IN ('unknown_imei', 'disabled', 'transport_mismatch')`),
      purge: db.prepare('DELETE FROM connection_failures WHERE last_seen < ?'),
      trim: db.prepare(`DELETE FROM connection_failures WHERE id NOT IN
        (SELECT id FROM connection_failures ORDER BY last_seen DESC LIMIT ?)`),
    };
  }

  /** Enregistre un échec et retourne la ligne agrégée. */
  record({ transport, address, port = null, kind, imei = '', message, sample = null }) {
    const addr = normalizeAddress(address);
    const now = Date.now();
    this.stmt.upsert.run(transport, addr, kind, imei || '', message, sample, port, now, now);

    // Console : un message par minute et par ligne agrégée
    const key = `${transport}|${addr}|${kind}|${imei}`;
    if (now - (this.lastConsole.get(key) || 0) >= 60000) {
      if (this.lastConsole.size > 2000) this.lastConsole.clear();
      this.lastConsole.set(key, now);
      this.log.warn(`[${transport}] ${addr}${port ? ':' + port : ''}${imei ? ' (' + imei + ')' : ''} : ${message}`);
    }
    return serialize(this.stmt.byKey.get(transport, addr, kind, imei || ''));
  }

  /** hiddenImeis : IMEI à masquer (trackers enregistrés que l'utilisateur ne voit pas). */
  list({ hours = 24, kind, transport, limit = 500, hiddenImeis = null } = {}) {
    const where = [];
    const args = [];
    if (hiddenImeis && hiddenImeis.length) { where.push("(transport = 'web' OR imei NOT IN (SELECT value FROM json_each(?)))"); args.push(JSON.stringify(hiddenImeis)); }
    if (hours > 0) { where.push('last_seen >= ?'); args.push(Date.now() - hours * 3600 * 1000); }
    if (kind) { where.push('kind = ?'); args.push(kind); }
    if (transport) { where.push('transport = ?'); args.push(transport); }
    const clause = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const items = this.db.prepare(`SELECT * FROM connection_failures ${clause}
      ORDER BY last_seen DESC LIMIT ?`).all(...args, limit).map(serialize);

    // Résumé par type sur la même période (sans le filtre de type)
    const sWhere = where.filter((w) => !w.startsWith('kind'));
    const sArgs = args.filter((_, i) => !where[i].startsWith('kind'));
    const summary = this.db.prepare(`SELECT kind, COUNT(*) AS entries, SUM(attempts) AS attempts,
        COUNT(DISTINCT address) AS addresses, MAX(last_seen) AS last_seen
      FROM connection_failures ${sWhere.length ? `WHERE ${sWhere.join(' AND ')}` : ''}
      GROUP BY kind ORDER BY attempts DESC`).all(...sArgs)
      .map((s) => ({ ...s, label: KINDS[s.kind]?.label || s.kind }));
    return { summary, items };
  }

  get(id) {
    return serialize(this.db.prepare('SELECT * FROM connection_failures WHERE id = ?').get(id));
  }

  remove(id) {
    return Number(this.stmt.deleteOne.run(id).changes);
  }

  clear({ kind, hiddenImeis = null } = {}) {
    const where = [];
    const args = [];
    if (kind) { where.push('kind = ?'); args.push(kind); }
    if (hiddenImeis && hiddenImeis.length) { where.push("(transport = 'web' OR imei NOT IN (SELECT value FROM json_each(?)))"); args.push(JSON.stringify(hiddenImeis)); }
    const clause = where.length ? `WHERE ${where.join(' AND ')}` : '';
    return Number(this.db.prepare(`DELETE FROM connection_failures ${clause}`).run(...args).changes);
  }

  /** Le matériel vient d'être créé ou modifié : ses refus passés ne sont plus d'actualité. */
  forgetImei(imei) {
    return Number(this.stmt.deleteForImei.run(imei).changes);
  }

  purge(days, maxRows = 5000) {
    let n = 0;
    if (days > 0) n += Number(this.stmt.purge.run(Date.now() - days * 86400 * 1000).changes);
    n += Number(this.stmt.trim.run(maxRows).changes);
    return n;
  }
}

function serialize(r) {
  if (!r) return null;
  const web = r.transport === 'web';
  return {
    id: r.id,
    transport: r.transport,
    address: r.address,
    lastPort: r.last_port,
    kind: r.kind,
    label: KINDS[r.kind]?.label || r.kind,
    hint: KINDS[r.kind]?.hint || null,
    imei: web ? null : r.imei || null,
    username: web ? r.imei || null : null,
    message: r.message,
    sample: r.sample,
    firstSeen: r.first_seen,
    lastSeen: r.last_seen,
    attempts: r.attempts,
  };
}

/** Analyse les premiers octets d'une connexion TCP qui n'a pas envoyé d'IMEI valide. */
function classifyTcpGarbage(buf, { timedOut = false } = {}) {
  if (!buf.length) {
    return {
      kind: 'empty',
      message: timedOut ? 'aucune donnée reçue en 30 s, connexion fermée par le serveur' : 'connexion fermée sans aucune donnée reçue',
      sample: null,
    };
  }
  const sample = toHex(buf, 48);
  if (buf[0] === 0x16 && buf[1] === 0x03) return { kind: 'tls', message: 'négociation TLS reçue (connexion chiffrée)', sample };
  const head = buf.subarray(0, 8).toString('latin1');
  if (/^(GET|POST|HEAD|PUT|DELETE|OPTIONS|CONNECT|PATCH) /.test(head)) {
    const firstLine = buf.toString('latin1').split('\r\n')[0].slice(0, 120);
    return { kind: 'http', message: `requête HTTP : ${firstLine}`, sample };
  }
  return { kind: 'invalid_data', message: `${buf.length}${buf.length >= 64 ? '+' : ''} octet(s) reçus sans IMEI valide`, sample };
}

function toHex(buf, max) {
  const hex = buf.subarray(0, max).toString('hex').replace(/(..)(?!$)/g, '$1 ');
  return buf.length > max ? `${hex} …` : hex;
}

module.exports = { FailureLog, KINDS, WEB_KINDS, classifyTcpGarbage, toHex, normalizeAddress };
