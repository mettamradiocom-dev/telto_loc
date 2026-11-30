'use strict';

/**
 * CRC-16/IBM (polynôme 0xA001 réfléchi, init 0x0000) utilisé par Teltonika
 * pour les trames TCP (Codec 8, 8E, 16, 12).
 */
function crc16ibm(buf, start = 0, end = buf.length) {
  let crc = 0x0000;
  for (let i = start; i < end; i++) {
    crc ^= buf[i];
    for (let b = 0; b < 8; b++) {
      crc = crc & 1 ? (crc >>> 1) ^ 0xa001 : crc >>> 1;
    }
  }
  return crc & 0xffff;
}

module.exports = { crc16ibm };
