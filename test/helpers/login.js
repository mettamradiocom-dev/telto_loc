'use strict';

/**
 * Connexion complète pour les tests : mot de passe, puis configuration de la 2FA (premier passage)
 * ou code TOTP calculé avec src/totp.js. N'est pas un fichier de test (non couvert par test/*.test.js).
 *
 * L'anti-rejeu du serveur refuse un pas de temps déjà utilisé par le compte : le helper mémorise le
 * dernier pas accepté et prend le suivant dans la fenêtre tolérée (±1 pas de 30 s), puis, si la
 * fenêtre est épuisée (plus de 2 connexions du même compte en 30 s), un code de secours.
 */

const { totp, timeStep } = require('../../src/totp');

/**
 * Requêteur fetch : (chemin, corps) -> { status, setCookie: string[], data }.
 * headers : en-têtes ajoutés (ex. X-Forwarded-For).
 */
function fetchRequester(base, headers = {}) {
  return async (path, body) => {
    const r = await fetch(base + path, {
      method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body),
    });
    const text = await r.text();
    let data = text;
    try { data = JSON.parse(text); } catch { /* texte brut */ }
    return { status: r.status, setCookie: r.headers.getSetCookie(), data };
  };
}

/** Un helper par serveur : il retient le secret et les codes de secours de chaque compte configuré. */
function createLoginHelper() {
  const accounts = new Map(); // identifiant (minuscules) -> { secret, lastStep, recovery: [] }

  /** Code suivant non encore utilisé pour ce compte (TOTP dans la fenêtre, sinon code de secours). */
  function nextCode(state) {
    const now = timeStep();
    const step = Math.max(now, state.lastStep + 1);
    if (step <= now + 1) {
      state.lastStep = step;
      return totp(state.secret, { step });
    }
    const code = state.recovery.shift();
    if (!code) throw new Error('codes de secours épuisés dans le helper de test');
    return code;
  }

  /**
   * Connexion complète. Retourne { status, cookie, user, data, setCookie, first } ;
   * status est celui de la dernière étape (200 si connecté).
   */
  async function login(request, username, password) {
    const first = await request('/auth/login', { username, password });
    if (first.status !== 200) return { ...first, cookie: null, user: null, first: first.data };
    const key = String(username).toLowerCase();
    let res;
    if (first.data.step === 'setup') {
      const state = { secret: first.data.secret, lastStep: timeStep(), recovery: [] };
      res = await request('/auth/login/setup', { challenge: first.data.challenge, code: totp(state.secret, { step: state.lastStep }) });
      if (res.status === 200) {
        state.recovery = [...res.data.recoveryCodes];
        accounts.set(key, state);
      }
    } else {
      const state = accounts.get(key);
      if (!state) throw new Error(`2FA de « ${username} » configurée hors du helper`);
      res = await request('/auth/login/totp', { challenge: first.data.challenge, code: nextCode(state) });
    }
    const cookie = res.status === 200 && res.setCookie.length ? res.setCookie[0].split(';')[0] : null;
    return { ...res, cookie, user: res.data?.user || null, first: first.data };
  }

  /** Secret et codes de secours connus pour un compte (tests de la 2FA). */
  const account = (username) => accounts.get(String(username).toLowerCase());

  return { login, account, nextCode: (username) => nextCode(account(username)) };
}

module.exports = { createLoginHelper, fetchRequester };
