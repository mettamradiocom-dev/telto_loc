'use strict';

/**
 * Dictionnaire (partiel) des éléments IO du FMM920 / famille FMx9.
 * scale : multiplicateur appliqué à la valeur brute
 * signed : la valeur brute doit être réinterprétée comme signée
 * values : libellés des valeurs énumérées
 */
const IO = {
  1: { name: 'Entrée digitale 1', key: 'din1', values: { 0: 'Off', 1: 'On' } },
  9: { name: 'Entrée analogique 1', key: 'ain1', unit: 'V', scale: 0.001 },
  11: { name: 'ICCID1', key: 'iccid1' },
  14: { name: 'ICCID2', key: 'iccid2' },
  16: { name: 'Odomètre total', key: 'totalOdometer', unit: 'km', scale: 0.001 },
  17: { name: 'Axe X', key: 'axisX', unit: 'mG', signed: true },
  18: { name: 'Axe Y', key: 'axisY', unit: 'mG', signed: true },
  19: { name: 'Axe Z', key: 'axisZ', unit: 'mG', signed: true },
  21: { name: 'Signal GSM', key: 'gsmSignal', unit: '/5' },
  24: { name: 'Vitesse', key: 'speed', unit: 'km/h' },
  66: { name: 'Tension externe', key: 'externalVoltage', unit: 'V', scale: 0.001 },
  67: { name: 'Tension batterie', key: 'batteryVoltage', unit: 'V', scale: 0.001 },
  68: { name: 'Courant batterie', key: 'batteryCurrent', unit: 'A', scale: 0.001 },
  69: { name: 'Statut GNSS', key: 'gnssStatus', values: { 0: 'GNSS off', 1: 'GNSS on avec fix', 2: 'GNSS on sans fix', 3: 'GNSS en veille' } },
  80: { name: 'Mode données', key: 'dataMode', values: { 0: 'Home On Stop', 1: 'Home On Moving', 2: 'Roaming On Stop', 3: 'Roaming On Moving', 4: 'Unknown On Stop', 5: 'Unknown On Moving' } },
  113: { name: 'Niveau batterie', key: 'batteryLevel', unit: '%' },
  155: { name: 'Zone géofence 01', key: 'geofence01', values: { 0: 'Sortie', 1: 'Entrée' } },
  175: { name: 'Géofence auto', key: 'autoGeofence', values: { 0: 'Sortie', 1: 'Entrée' } },
  179: { name: 'Sortie digitale 1', key: 'dout1', values: { 0: 'Off', 1: 'On' } },
  181: { name: 'GNSS PDOP', key: 'pdop', scale: 0.1 },
  182: { name: 'GNSS HDOP', key: 'hdop', scale: 0.1 },
  199: { name: 'Odomètre trajet', key: 'tripOdometer', unit: 'km', scale: 0.001 },
  200: { name: 'Mode veille', key: 'sleepMode', values: { 0: 'Pas de veille', 1: 'GPS sleep', 2: 'Deep sleep', 3: 'Online sleep', 4: 'Ultra sleep' } },
  205: { name: 'GSM Cell ID', key: 'cellId' },
  206: { name: 'GSM Area Code', key: 'areaCode' },
  236: { name: 'Alarme', key: 'alarm', values: { 0: 'Réservé', 1: 'Alarme' } },
  237: { name: 'Type de réseau', key: 'networkType', values: { 0: '3G', 1: 'GSM', 2: '4G', 3: 'LTE CAT M1', 4: 'LTE CAT NB1', 99: 'Inconnu' } },
  239: { name: 'Contact (ignition)', key: 'ignition', values: { 0: 'Off', 1: 'On' } },
  240: { name: 'Mouvement', key: 'movement', values: { 0: 'Off', 1: 'On' } },
  241: { name: 'Opérateur GSM', key: 'gsmOperator' },
  243: { name: 'Durée événement conduite', key: 'greenDrivingDuration', unit: 'ms' },
  246: { name: 'Remorquage', key: 'towing', values: { 0: 'Non', 1: 'Remorquage' } },
  247: { name: 'Détection de choc', key: 'crash', values: { 1: 'Choc', 2: 'Trace limitée', 3: 'Trace complète', 4: 'Trace complète haute résolution', 5: 'Choc + trace complète' } },
  249: { name: 'Brouillage (jamming)', key: 'jamming', values: { 0: 'Fin', 1: 'Brouillage détecté' } },
  250: { name: 'Trajet', key: 'trip', values: { 0: 'Fin de trajet', 1: 'Début de trajet' } },
  251: { name: 'Ralenti (idling)', key: 'idling', values: { 0: 'Fin', 1: 'Ralenti' } },
  252: { name: 'Débranchement', key: 'unplug', values: { 0: 'Batterie présente', 1: 'Batterie débranchée' } },
  253: { name: 'Conduite (type)', key: 'greenDrivingType', values: { 1: 'Accélération brusque', 2: 'Freinage brusque', 3: 'Virage brusque' } },
  254: { name: 'Conduite (valeur)', key: 'greenDrivingValue', unit: 'g', scale: 0.01 },
  255: { name: 'Excès de vitesse', key: 'overSpeeding', unit: 'km/h' },
};

function toSigned(value, size) {
  if (typeof value !== 'number') return value;
  const bits = size * 8;
  if (bits >= 53) return value;
  const max = 2 ** (bits - 1);
  return value >= max ? value - 2 ** bits : value;
}

/** Transforme { id: {size, value} } en liste lisible. */
function describeIo(io) {
  const out = [];
  for (const [idStr, entry] of Object.entries(io || {})) {
    const id = Number(idStr);
    const def = IO[id];
    let raw = entry.value;
    let value = raw;
    let display;
    if (def) {
      if (def.signed && typeof entry.size === 'number') value = toSigned(raw, entry.size);
      if (def.values && def.values[value] !== undefined) {
        display = def.values[value];
      } else if (def.scale && typeof value === 'number') {
        value = Math.round(value * def.scale * 1000) / 1000;
        display = `${value}${def.unit ? ' ' + def.unit : ''}`;
      } else {
        display = `${value}${def.unit ? ' ' + def.unit : ''}`;
      }
    } else {
      display = String(raw);
    }
    out.push({ id, name: def ? def.name : `IO ${id}`, key: def ? def.key : null, raw, value, display });
  }
  return out.sort((a, b) => a.id - b.id);
}

module.exports = { IO, describeIo };
