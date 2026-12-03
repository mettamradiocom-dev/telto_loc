/* MAirTrack — interface web (JavaScript natif, sans framework) */
(() => {
  'use strict';

  const ROLE_LABEL = { admin: 'Administrateur', user: 'Utilisateur' };
  // Permissions d'un compte « Utilisateur » (le serveur fait foi ; l'interface ne fait que refléter)
  const PERMS = [
    { id: 'edit_devices', label: 'Modifier les matériels', short: 'Modification', hint: 'Modifier la fiche (nom, IMEI, transport, codec…) des trackers auxquels il a accès.' },
    { id: 'send_commands', label: 'Envoyer des commandes', short: 'Commandes', hint: 'Envoyer et annuler des commandes Codec 12, y compris l\'envoi répété, sur ses trackers.' },
    { id: 'manage_devices', label: 'Ajouter / supprimer des matériels', short: 'Ajout/suppression', hint: 'Ajouter des trackers (il voit ceux qu\'il crée) et supprimer ceux auxquels il a accès.' },
    { id: 'view_failures', label: 'Voir les connexions échouées', short: 'Connexions', hint: 'Accès à la page Connexions (IMEI inconnus, mauvais protocole…), limitée à ses trackers.' },
  ];
  const CMD_STATUS = {
    pending: ['En attente', 'off'], sent: ['Envoyée', 'warn'], answered: ['Répondue', 'ok'],
    timeout: ['Sans réponse', 'danger'], cancelled: ['Annulée', 'off'],
  };
  const COMMAND_PRESETS = [
    ['getinfo', 'Informations'], ['getstatus', 'Statut'], ['getgps', 'Position GPS'], ['getver', 'Version'],
    ['getio', 'États IO'], ['getrecord', 'Forcer un envoi'], ['setdigout 1', 'Sortie 1 ON'],
    ['setdigout 0', 'Sortie 1 OFF'], ['cpureset', 'Redémarrer'],
  ];

  const state = {
    user: null,
    server: null,
    devices: new Map(),
    selectedId: null,
    filter: '',
    markers: new Map(),
    history: null,
    commands: [],
    ws: null,
  };

  /* ------------------------------------------------------------ */
  /* Utilitaires                                                    */
  /* ------------------------------------------------------------ */

  const $ = (s, root = document) => root.querySelector(s);
  const $$ = (s, root = document) => [...root.querySelectorAll(s)];
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmtDate = (t) => (t ? new Date(t).toLocaleString('fr-FR') : '—');
  /** perm : « admin », un nom de permission, ou plusieurs séparés par des espaces (l'un d'eux suffit). */
  const can = (perm) => !!state.user && (state.user.role === 'admin'
    || String(perm).split(/\s+/).some((p) => p !== 'admin' && !!state.user.permissions?.[p]));

  function ago(t) {
    if (!t) return 'jamais';
    const s = Math.round((Date.now() - t) / 1000);
    if (s < 60) return `il y a ${Math.max(s, 0)} s`;
    if (s < 3600) return `il y a ${Math.round(s / 60)} min`;
    if (s < 86400) return `il y a ${Math.round(s / 3600)} h`;
    return `il y a ${Math.round(s / 86400)} j`;
  }

  function toast(msg, type = '') {
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = msg;
    $('#toasts').appendChild(el);
    setTimeout(() => el.remove(), 4500);
  }

  async function api(path, options = {}) {
    const opts = { headers: {}, ...options };
    if (opts.body && typeof opts.body !== 'string') {
      opts.body = JSON.stringify(opts.body);
      opts.headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(`/api${path}`, opts);
    const data = res.headers.get('content-type')?.includes('json') ? await res.json() : null;
    // Étapes de connexion (mot de passe, code) : un 401 est une erreur de saisie, pas une session expirée
    if (res.status === 401 && !path.startsWith('/auth/login')) {
      // Session supprimée côté serveur alors que l'interface était ouverte : message à l'écran de connexion
      showLogin(state.user ? 'expired' : null);
      throw new Error('Session expirée');
    }
    if (res.status === 403 && data?.twoFactorRequired) {
      // Session ouverte avant la mise en place de la double authentification : configuration à la connexion
      showLogin();
      $('#login-error').textContent = data.error;
      throw new Error(data.error);
    }
    if (!res.ok) {
      const err = new Error(data?.error || `Erreur ${res.status}`);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  const toLocalInput = (t) => {
    const d = new Date(t);
    d.setMinutes(d.getMinutes() - d.getTimezoneOffset());
    return d.toISOString().slice(0, 16);
  };

  /* ------------------------------------------------------------ */
  /* Déconnexion automatique (inactivité)                          */
  /* ------------------------------------------------------------ */

  /**
   * Le serveur fait foi (src/sessionTimeout.js) : il supprime la session après IDLE_TIMEOUT_MINUTES
   * sans activité signalée, ou PAGE_CLOSE_LOGOUT_SECONDS après la fermeture du dernier onglet.
   * Cette partie :
   *  - signale l'activité par le WebSocket ({ type: 'activity' }), au plus une fois par minute ;
   *  - affiche un avertissement avec compte à rebours 1 min avant l'expiration ;
   *  - partage l'activité entre les onglets (BroadcastChannel, et localStorage en secours) pour qu'une
   *    action dans un onglet garde les autres connectés ;
   *  - affiche la raison de la déconnexion à l'écran de connexion.
   * Actions comptées : clic / appui (souris, stylet, doigt), touche, molette, toucher. Le défilement
   * passe par ces actions (molette, doigt, clavier, barre de défilement). Le simple mouvement de souris
   * et l'évènement « scroll » ne comptent pas : une souris qui bouge seule (vibration, logiciel
   * « anti-veille ») ou un défilement provoqué par la page garderait sinon la session ouverte
   * indéfiniment devant un écran de suivi sans personne. Les requêtes automatiques (rafraîchissements,
   * répétition des commandes) ne passent pas par ici et ne comptent donc pas.
   */
  const autoLogout = (() => {
    const EVENTS = ['pointerdown', 'keydown', 'wheel', 'touchstart'];
    const STORE_ACTIVITY = 'tl_last_activity';
    const STORE_EVENT = 'tl_session_event';
    let cfg = { idleTimeoutMinutes: 0, pageCloseLogoutSeconds: 0 };
    let idleMs = 0;
    let warnMs = 60000;
    let sendEveryMs = 60000;
    let running = false;
    let lastAction = 0; // dernière action de l'utilisateur, tous onglets confondus
    let lastSent = 0; // dernier signalement au serveur depuis cet onglet
    let sendTimer = null;
    let tick = null;
    let banner = null;
    let channel = null;

    const storeGet = (k) => { try { return localStorage.getItem(k); } catch { return null; } };
    const storeSet = (k, v) => { try { localStorage.setItem(k, v); } catch { /* stockage indisponible */ } };

    const duration = (ms) => {
      if (ms >= 60000) {
        const min = Math.round(ms / 6000) / 10;
        return `${String(min).replace('.', ',')} min`;
      }
      return `${Math.round(ms / 1000)} s`;
    };

    function message(reason) {
      if (reason === 'idle') return `Session expirée après ${duration(idleMs || cfg.idleTimeoutMinutes * 60000)} d'inactivité. Veuillez vous reconnecter.`;
      if (reason === 'page_closed') {
        return `Session fermée : aucune page MAirTrack n'est restée ouverte pendant ${duration(cfg.pageCloseLogoutSeconds * 1000)}. Veuillez vous reconnecter.`;
      }
      if (reason === 'manual') return 'Vous avez été déconnecté (déconnexion depuis un autre onglet).';
      return 'Votre session a expiré. Veuillez vous reconnecter.';
    }

    /** Message à l'écran de connexion (élément créé au besoin, au-dessus des erreurs de connexion). */
    function showNotice(reason) {
      let el = $('#login-notice');
      if (!reason) { if (el) el.classList.add('hidden'); return; }
      if (!el) {
        el = document.createElement('p');
        el.id = 'login-notice';
        el.className = 'login-notice';
        el.setAttribute('role', 'status');
        const anchor = $('#login-error');
        if (anchor) anchor.parentNode.insertBefore(el, anchor);
        else $('#login-screen').prepend(el);
      }
      el.textContent = message(reason);
      el.classList.remove('hidden');
    }

    /* --- Partage entre onglets --- */
    function share(msg) {
      try { channel?.postMessage(msg); } catch { /* ignoré */ }
      if (msg.type === 'activity') storeSet(STORE_ACTIVITY, String(msg.at));
      else storeSet(STORE_EVENT, JSON.stringify({ ...msg, at: Date.now() }));
    }
    function onPeer(msg) {
      if (!msg || !running) return;
      if (msg.type === 'activity' && Number(msg.at) > lastAction) {
        lastAction = Number(msg.at);
        check();
      } else if (msg.type === 'logout' && state.user) {
        showLogin(msg.reason);
      }
    }
    try {
      channel = new BroadcastChannel('mairtrack-session');
      channel.onmessage = (e) => onPeer(e.data);
    } catch { channel = null; }
    window.addEventListener('storage', (e) => {
      try {
        if (e.key === STORE_ACTIVITY && e.newValue) onPeer({ type: 'activity', at: Number(e.newValue) });
        else if (e.key === STORE_EVENT && e.newValue && !channel) onPeer(JSON.parse(e.newValue));
      } catch { /* ignoré */ }
    });

    /* --- Signalement au serveur --- */
    function sendNow() {
      clearTimeout(sendTimer);
      sendTimer = null;
      if (!running) return;
      const ws = state.ws;
      if (ws && ws.readyState === 1) {
        ws.send(JSON.stringify({ type: 'activity' }));
        lastSent = Date.now();
      } else {
        sendTimer = setTimeout(sendNow, 2000); // WebSocket en cours de (re)connexion
      }
    }
    /** Au plus un envoi par intervalle ; une action pendant l'intervalle est envoyée à sa fin. */
    function scheduleSend(force = false) {
      const wait = force ? 0 : lastSent + sendEveryMs - Date.now();
      if (wait <= 0) return sendNow();
      if (!sendTimer) sendTimer = setTimeout(sendNow, wait);
    }

    function onUserAction() {
      if (!running || !idleMs) return;
      const now = Date.now();
      const warned = !!banner && !banner.classList.contains('hidden');
      if (!warned && now - lastAction < 1000) return; // molette, frappe : une fois par seconde suffit
      lastAction = now;
      share({ type: 'activity', at: now });
      scheduleSend(warned); // avertissement affiché : envoi immédiat
      check();
    }

    /* --- Avertissement --- */
    function ensureBanner() {
      if (banner) return banner;
      banner = document.createElement('div');
      banner.className = 'idle-warning hidden';
      banner.setAttribute('role', 'alertdialog');
      banner.setAttribute('aria-live', 'assertive');
      banner.setAttribute('aria-labelledby', 'idle-warning-text');
      banner.innerHTML = `<p id="idle-warning-text">Vous allez être déconnecté dans <strong class="idle-count">60 s</strong> faute d'activité.</p>
        <button type="button" class="btn primary idle-stay">Rester connecté</button>`;
      banner.querySelector('.idle-stay').addEventListener('click', () => {
        lastAction = Date.now();
        share({ type: 'activity', at: lastAction });
        scheduleSend(true);
        check();
      });
      document.body.appendChild(banner);
      return banner;
    }
    function hideWarning() { if (banner) banner.classList.add('hidden'); }

    function check() {
      if (!running || !idleMs) return;
      const stored = Number(storeGet(STORE_ACTIVITY)) || 0;
      if (stored > lastAction && stored <= Date.now()) lastAction = stored;
      const left = lastAction + idleMs - Date.now();
      if (left <= 0) return expire();
      if (left > warnMs) return hideWarning();
      const b = ensureBanner();
      b.querySelector('.idle-count').textContent = `${Math.ceil(left / 1000)} s`;
      if (b.classList.contains('hidden')) {
        b.classList.remove('hidden');
        b.querySelector('.idle-stay').focus({ preventScroll: true });
      }
    }

    /** Délai écoulé dans cet onglet : déconnexion sans attendre le prochain passage du serveur. */
    function expire() {
      share({ type: 'logout', reason: 'idle' });
      showLogin('idle');
      fetch('/api/auth/logout', { method: 'POST' }).catch(() => {});
    }

    for (const ev of EVENTS) document.addEventListener(ev, onUserAction, { capture: true, passive: true });
    // Onglet fermé avec une action non encore signalée : envoi immédiat
    window.addEventListener('pagehide', () => { if (sendTimer && running) sendNow(); });

    return {
      /** Après connexion : session = { idleTimeoutMinutes, pageCloseLogoutSeconds } (GET /api/server). */
      start(session) {
        cfg = { ...cfg, ...(session || {}) };
        idleMs = Math.max(0, Number(cfg.idleTimeoutMinutes) || 0) * 60000;
        warnMs = Math.min(60000, idleMs / 2);
        sendEveryMs = Math.min(60000, Math.max(1000, idleMs / 4));
        showNotice(null);
        hideWarning();
        clearInterval(tick);
        running = true;
        if (!idleMs) return;
        // L'ouverture ou le rechargement de la page est une action de l'utilisateur
        lastAction = Date.now();
        lastSent = 0;
        share({ type: 'activity', at: lastAction });
        scheduleSend(true);
        tick = setInterval(check, 1000);
      },
      /** Retour à l'écran de connexion ; reason : raison affichée (idle, page_closed, manual, expired…). */
      stop(reason) {
        running = false;
        clearInterval(tick);
        clearTimeout(sendTimer);
        tick = sendTimer = null;
        hideWarning();
        if (reason) showNotice(reason);
      },
      shareLogout(reason) { share({ type: 'logout', reason }); },
    };
  })();

  /* ------------------------------------------------------------ */
  /* Connexion                                                     */
  /* ------------------------------------------------------------ */

  /** reason (facultatif) : raison de la déconnexion affichée à l'écran de connexion (voir autoLogout). */
  function showLogin(reason = null) {
    if (state.ws) { state.ws.onclose = null; state.ws.close(); state.ws = null; }
    autoLogout.stop(reason);
    state.user = null;
    $('#app').classList.add('hidden');
    $('#login-screen').classList.remove('hidden');
    resetLoginFlow();
  }

  /* Thème : auto / clair / sombre (clé tl_theme) */
  function currentTheme() {
    try { const t = localStorage.getItem('tl_theme'); if (t === 'light' || t === 'dark') return t; } catch { /* ignoré */ }
    return 'auto';
  }
  function applyTheme(choice) {
    if (choice === 'light' || choice === 'dark') document.documentElement.setAttribute('data-theme', choice);
    else document.documentElement.removeAttribute('data-theme');
    $$('[data-theme-choice]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.themeChoice === choice)));
  }
  $$('[data-theme-choice]').forEach((b) => b.addEventListener('click', () => {
    const choice = b.dataset.themeChoice;
    try { if (choice === 'auto') localStorage.removeItem('tl_theme'); else localStorage.setItem('tl_theme', choice); } catch { /* ignoré */ }
    applyTheme(choice);
  }));
  applyTheme(currentTheme());

  /* ------------------------------------------------------------ */
  /* Connexion en deux étapes : mot de passe puis double authentification (obligatoire)          */
  /* ------------------------------------------------------------ */

  // challenge : jeton de l'étape 2 renvoyé par le serveur après le mot de passe (5 min, sans session)
  const loginFlow = { challenge: null, username: '', recoveryMode: false, busy: false };
  const LOGIN_CARDS = ['#login-form', '#totp-form', '#setup-form', '#recovery-screen'];

  function showLoginCard(sel) {
    LOGIN_CARDS.forEach((c) => $(c).classList.toggle('hidden', c !== sel));
    const input = $(`${sel} input:not([type=checkbox])`);
    if (input) setTimeout(() => input.focus(), 0);
  }

  /** Retour à l'écran du mot de passe (déconnexion, étape expirée, blocage) ; error : message à afficher ('' efface). */
  function resetLoginFlow(error = null) {
    loginFlow.challenge = null;
    loginFlow.recoveryMode = false;
    ['#totp-form', '#setup-form'].forEach((f) => $(f).reset());
    ['#totp-error', '#setup-error'].forEach((el) => { $(el).textContent = ''; });
    $('#recovery-panel').innerHTML = '';
    if (error !== null) $('#login-error').textContent = error;
    showLoginCard('#login-form');
  }
  $$('[data-login-back]').forEach((b) => b.addEventListener('click', () => resetLoginFlow('')));

  /** Copie dans le presse-papiers (repli sans API Clipboard, ex. page en HTTP sur le réseau local). */
  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch { /* repli ci-dessous */ }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch { ok = false; }
    ta.remove();
    return ok;
  }

  const groupKey = (secret) => String(secret).replace(/(.{4})(?=.)/g, '$1 ');

  /** QR code de l'URL otpauth:// (module public/js/qr.js) ; sans module, seule la clé texte est proposée. */
  function renderQr(el, otpauthUrl) {
    let svg = '';
    try { if (window.MAirQR && typeof window.MAirQR.toSvg === 'function') svg = window.MAirQR.toSvg(otpauthUrl, { ecc: 'M', margin: 4 }); } catch { svg = ''; }
    el.innerHTML = svg;
    el.classList.toggle('hidden', !svg);
    return !!svg;
  }

  /** Affiche l'étape de configuration (secret proposé par le serveur). Utilisé à la connexion et dans Paramètres. */
  function fillSetup(root, { secret, otpauthUrl }) {
    const hasQr = renderQr($('.qr-frame', root), otpauthUrl);
    $('[data-setup-intro]', root).textContent = hasQr
      ? 'Impossible de scanner\u00a0? Saisissez cette clé (type «\u00a0basé sur l\'heure\u00a0»)\u00a0:'
      : 'Dans l\'application, choisissez «\u00a0Saisir une clé de configuration\u00a0» (type «\u00a0basé sur l\'heure\u00a0») et entrez\u00a0:';
    $('[data-setup-key]', root).textContent = groupKey(secret);
    $('[data-setup-copy]', root).onclick = async () => toast(await copyText(secret) ? 'Clé copiée' : 'Copie impossible : recopiez la clé', '');
  }

  function recoveryText(codes, username) {
    return [
      'MAirTrack — codes de secours de double authentification',
      `Compte : ${username}`,
      `Générés le : ${new Date().toLocaleString('fr-FR')}`,
      '',
      ...codes.map((c, i) => `${String(i + 1).padStart(2, ' ')}. ${c}`),
      '',
      'Chaque code ne peut servir qu\'une seule fois, à la place du code de l\'application.',
      'Conservez-les en lieu sûr (gestionnaire de mots de passe, papier rangé).',
      '',
    ].join('\r\n');
  }

  /** Bloc des codes de secours avec Copier / Télécharger .txt / Imprimer. */
  function recoveryPanel(container, codes, username) {
    container.innerHTML = `
      <p class="muted small">Ces codes remplacent l'application d'authentification si vous perdez votre téléphone.
        <b>Ils ne seront plus affichés.</b> Chaque code ne sert qu'une fois.</p>
      <ol class="recovery-codes">${codes.map((c) => `<li><code>${esc(c)}</code></li>`).join('')}</ol>
      <div class="row recovery-actions">
        <button type="button" class="btn small" data-rc="copy">Copier</button>
        <button type="button" class="btn small" data-rc="download">Télécharger .txt</button>
        <button type="button" class="btn small" data-rc="print">Imprimer</button>
      </div>`;
    const text = recoveryText(codes, username);
    $('[data-rc=copy]', container).addEventListener('click', async () => toast(await copyText(text) ? 'Codes copiés' : 'Copie impossible : recopiez les codes', ''));
    $('[data-rc=download]', container).addEventListener('click', () => {
      const url = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }));
      const a = Object.assign(document.createElement('a'), { href: url, download: `mairtrack-codes-secours-${username}.txt` });
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
    $('[data-rc=print]', container).addEventListener('click', () => {
      document.body.classList.add('printing-codes');
      container.closest('.login-card, .modal')?.classList.add('print-target');
      window.print();
      document.body.classList.remove('printing-codes');
      $$('.print-target').forEach((el) => el.classList.remove('print-target'));
    });
  }

  /** Code saisi : chiffres sans espaces ; code de secours tel quel. */
  const cleanCode = (v, recovery = false) => (recovery ? String(v || '').trim() : String(v || '').replace(/\s/g, ''));

  /** Erreur d'une étape 2 : étape expirée ou blocage -> retour au mot de passe ; sinon message sur place. */
  function stepError(err, el, input) {
    if (err.status === 429 || /expirée/.test(err.message) || err.status === 409) {
      resetLoginFlow(err.message);
      return;
    }
    $(el).textContent = err.message;
    input.select();
  }

  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (loginFlow.busy) return;
    const f = new FormData(e.target);
    $('#login-error').textContent = '';
    loginFlow.busy = true;
    try {
      const r = await api('/auth/login', { method: 'POST', body: { username: f.get('username'), password: f.get('password') } });
      e.target.password.value = '';
      loginFlow.challenge = r.challenge;
      loginFlow.username = String(f.get('username') || '').trim();
      if (r.step === 'setup') {
        fillSetup($('#setup-form'), r);
        showLoginCard('#setup-form');
      } else {
        setRecoveryMode(false);
        showLoginCard('#totp-form');
      }
    } catch (err) {
      $('#login-error').textContent = err.message;
    } finally {
      loginFlow.busy = false;
    }
  });

  function setRecoveryMode(on) {
    loginFlow.recoveryMode = on;
    const input = $('#totp-code');
    input.value = '';
    $('#totp-error').textContent = '';
    $('#totp-label').textContent = on ? 'Code de secours' : 'Code à 6 chiffres';
    $('#totp-help').innerHTML = on
      ? 'Saisissez l\'un de vos codes de secours (format <code>xxxx-xxxx</code>). Il ne pourra plus resservir.'
      : 'Ouvrez votre application d\'authentification (Google Authenticator, Microsoft Authenticator…) et saisissez le code à 6 chiffres affiché pour <b>MAirTrack</b>.';
    input.setAttribute('inputmode', on ? 'text' : 'numeric');
    input.setAttribute('autocomplete', on ? 'off' : 'one-time-code');
    input.setAttribute('pattern', on ? '[A-Za-z0-9 \\-]{8,11}' : '[0-9 ]{6,7}');
    input.setAttribute('maxlength', on ? '11' : '7');
    input.setAttribute('placeholder', on ? 'xxxx-xxxx' : '123456');
    $('#totp-recovery-toggle').textContent = on ? 'Utiliser le code de l\'application' : 'Utiliser un code de secours';
    input.focus();
  }
  $('#totp-recovery-toggle').addEventListener('click', () => setRecoveryMode(!loginFlow.recoveryMode));

  // 6 chiffres saisis (ou collés) : validation automatique
  const autoSubmit = (form, input, isRecovery) => input.addEventListener('input', () => {
    if (!isRecovery() && /^\d{6}$/.test(cleanCode(input.value)) && !loginFlow.busy) form.requestSubmit();
  });
  autoSubmit($('#totp-form'), $('#totp-code'), () => loginFlow.recoveryMode);
  autoSubmit($('#setup-form'), $('#setup-code'), () => false);

  $('#totp-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (loginFlow.busy) return;
    const input = $('#totp-code');
    $('#totp-error').textContent = '';
    loginFlow.busy = true;
    try {
      const r = await api('/auth/login/totp', { method: 'POST', body: { challenge: loginFlow.challenge, code: cleanCode(input.value, loginFlow.recoveryMode) } });
      resetLoginFlow('');
      $('#login-form').reset();
      await boot(r.user);
      if (r.recoveryCodeUsed) {
        const n = r.recoveryCodesLeft;
        toast(`Code de secours utilisé : il en reste ${n}.${n <= 3 ? ' Générez-en de nouveaux dans Paramètres.' : ''}`, n <= 3 ? 'error' : '');
      }
    } catch (err) {
      stepError(err, '#totp-error', input);
    } finally {
      loginFlow.busy = false;
    }
  });

  $('#setup-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (loginFlow.busy) return;
    const input = $('#setup-code');
    $('#setup-error').textContent = '';
    loginFlow.busy = true;
    try {
      const r = await api('/auth/login/setup', { method: 'POST', body: { challenge: loginFlow.challenge, code: cleanCode(input.value) } });
      loginFlow.challenge = null;
      // Session ouverte : codes de secours à conserver avant d'entrer
      recoveryPanel($('#recovery-panel'), r.recoveryCodes, r.user.username);
      $('#recovery-kept').checked = false;
      $('#recovery-continue').disabled = true;
      $('#recovery-continue').onclick = async () => {
        resetLoginFlow('');
        $('#login-form').reset();
        await boot(r.user);
        toast('Double authentification activée');
      };
      showLoginCard('#recovery-screen');
    } catch (err) {
      stepError(err, '#setup-error', input);
    } finally {
      loginFlow.busy = false;
    }
  });
  $('#recovery-kept').addEventListener('change', (e) => { $('#recovery-continue').disabled = !e.target.checked; });

  $('#logout-btn').addEventListener('click', async () => {
    await api('/auth/logout', { method: 'POST' }).catch(() => {});
    autoLogout.shareLogout('manual'); // les autres onglets reviennent aussi à l'écran de connexion
    showLogin();
  });

  /** Affiche ou masque les éléments selon les droits de l'utilisateur connecté. */
  function applyPermissions() {
    const user = state.user;
    $('#user-label').textContent = `${user.username} · ${ROLE_LABEL[user.role] || user.role}`;
    $$('[data-perm]').forEach((el) => el.classList.toggle('hidden', !can(el.dataset.perm)));
    if (!can('send_commands')) stopRepeat();
  }

  async function boot(user) {
    state.user = user;
    $('#login-screen').classList.add('hidden');
    $('#app').classList.remove('hidden');
    applyPermissions();

    state.server = await api('/server');
    autoLogout.start(state.server.session);
    const devices = await api('/devices');
    state.devices = new Map(devices.map((d) => [d.id, d]));
    initMap();
    renderDeviceList();
    syncMarkers(true);
    connectWs();
    route();
  }

  /* ------------------------------------------------------------ */
  /* Navigation                                                    */
  /* ------------------------------------------------------------ */

  const ROUTES = {
    '#/carte': 'map', '#/materiels': 'devices', '#/connexions': 'failures', '#/utilisateurs': 'users', '#/parametres': 'settings',
  };

  function route() {
    if (!state.user) return;
    let view = ROUTES[location.hash] || 'map';
    const needs = { devices: 'edit_devices manage_devices', failures: 'view_failures', users: 'admin' };
    if (needs[view] && !can(needs[view])) view = 'map';
    $$('.view').forEach((v) => v.classList.add('hidden'));
    $(`#view-${view}`).classList.remove('hidden');
    $$('#nav a').forEach((a) => a.classList.toggle('active', a.dataset.view === view));
    if (view === 'map') setTimeout(() => state.map && state.map.invalidateSize(), 0);
    if (view === 'devices') renderDevicesPage();
    if (view === 'failures') { setUnseenFailures(0); renderFailuresPage(); }
    if (view === 'users') renderUsersPage();
    if (view === 'settings') renderSettingsPage();
  }
  window.addEventListener('hashchange', route);

  /* ------------------------------------------------------------ */
  /* Temps réel                                                    */
  /* ------------------------------------------------------------ */

  function connectWs() {
    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    const ws = new WebSocket(`${proto}://${location.host}/ws`);
    state.ws = ws;
    ws.onopen = () => $('#ws-status').classList.add('on');
    ws.onclose = (ev) => {
      $('#ws-status').classList.remove('on');
      // 4001 : session supprimée par le serveur (inactivité, fermeture, déconnexion ailleurs)
      if (ev.code === 4001 && state.user) return showLogin(ev.reason || 'expired');
      if (state.user) setTimeout(async () => {
        try {
          const devices = await api('/devices');
          state.devices = new Map(devices.map((d) => [d.id, d]));
          refreshAll();
          connectWs();
        } catch { /* showLogin déjà appelé */ }
      }, 3000);
    };
    ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.type === 'device') {
        state.devices.set(msg.device.id, msg.device);
        refreshAll(msg.device.id);
      } else if (msg.type === 'snapshot') {
        state.devices = new Map(msg.devices.map((d) => [d.id, d]));
        if (state.selectedId && !state.devices.has(state.selectedId)) closeDetail();
        refreshAll();
      } else if (msg.type === 'me') {
        // Droits modifiés par un administrateur : appliqués sans reconnexion
        state.user = msg.user;
        applyPermissions();
        route();
        if (state.selectedId) renderCommands();
      } else if (msg.type === 'deviceDeleted') {
        state.devices.delete(msg.id);
        if (state.selectedId === msg.id) closeDetail();
        refreshAll();
      } else if (msg.type === 'command') {
        onCommandEvent(msg.command);
      } else if (msg.type === 'failure') {
        onFailureEvent(msg.failure);
      } else if (msg.type === 'logout') {
        showLogin(msg.reason); // envoyé juste avant la fermeture (code 4001)
      }
    };
  }

  function refreshAll(changedId) {
    renderDeviceList();
    syncMarkers(false);
    if (state.selectedId && (!changedId || changedId === state.selectedId)) renderDetailHeader(), renderLive();
    if (!$('#view-devices').classList.contains('hidden')) renderDevicesTable();
  }

  /* ------------------------------------------------------------ */
  /* Carte                                                         */
  /* ------------------------------------------------------------ */

  function initMap() {
    if (state.map) return;
    state.map = L.map('map', { zoomControl: true }).setView([46.6, 2.4], 6);
    const osmAttr = '&copy; Contributeurs <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a>';
    const common = { referrerPolicy: 'strict-origin-when-cross-origin', crossOrigin: true };
    const layers = {
      'OpenStreetMap': L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', { ...common, maxZoom: 19, attribution: osmAttr }),
      'OSM France': L.tileLayer('https://{s}.tile.openstreetmap.fr/osmfr/{z}/{x}/{y}.png', { ...common, subdomains: 'abc', maxZoom: 20, attribution: `${osmAttr} · OSM France` }),
      'CARTO clair': L.tileLayer('https://{s}.basemaps.cartocdn.com/rastertiles/voyager/{z}/{x}/{y}{r}.png', { ...common, subdomains: 'abcd', maxZoom: 20, attribution: `${osmAttr} · &copy; <a href="https://carto.com/attributions">CARTO</a>` }),
      'Satellite (Esri)': L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}', { ...common, maxZoom: 19, attribution: 'Tiles &copy; Esri' }),
    };
    let saved = null;
    try { saved = localStorage.getItem('tl_basemap'); } catch { /* stockage indisponible */ }
    (layers[saved] || layers['OpenStreetMap']).addTo(state.map);
    L.control.layers(layers, null, { position: 'topright' }).addTo(state.map);
    const setBasemapClass = (name) => $('#map').classList.toggle('basemap-plan', !/satellite/i.test(name || ''));
    setBasemapClass(layers[saved] ? saved : 'OpenStreetMap');
    state.map.on('baselayerchange', (e) => {
      setBasemapClass(e.name);
      try { localStorage.setItem('tl_basemap', e.name); } catch { /* ignoré */ }
    });
    state.historyLayer = L.layerGroup().addTo(state.map);
  }

  function markerIcon(d) {
    const moving = d.position && d.position.speed > 2;
    const inner = moving
      ? `<span class="arrow" style="transform: rotate(${d.position.angle - 90}deg)">➤</span>`
      : '●';
    return L.divIcon({
      className: '',
      html: `<div class="marker-pin ${d.online ? '' : 'offline'}" style="background:${esc(d.color)}">${inner}</div>`,
      iconSize: [30, 30],
      iconAnchor: [15, 15],
    });
  }

  function syncMarkers(fit) {
    if (!state.map) return;
    const seen = new Set();
    for (const d of state.devices.values()) {
      if (!d.position) continue;
      seen.add(d.id);
      const ll = [d.position.lat, d.position.lng];
      let m = state.markers.get(d.id);
      if (!m) {
        m = L.marker(ll, { icon: markerIcon(d) }).addTo(state.map);
        m.bindTooltip('', { direction: 'top', offset: [0, -16], className: 'marker-label' });
        m.on('click', () => selectDevice(d.id));
        state.markers.set(d.id, m);
      } else {
        m.setLatLng(ll);
        m.setIcon(markerIcon(d));
      }
      m.setTooltipContent(`${esc(d.name)} · ${d.position.speed} km/h`);
    }
    for (const [id, m] of state.markers) {
      if (!seen.has(id)) { m.remove(); state.markers.delete(id); }
    }
    if (fit && state.markers.size) {
      const b = L.latLngBounds([...state.markers.values()].map((m) => m.getLatLng()));
      state.map.fitBounds(b.pad(0.2), { maxZoom: 15 });
    }
  }

  /* ------------------------------------------------------------ */
  /* Liste des matériels (barre latérale)                          */
  /* ------------------------------------------------------------ */

  $('#device-search').addEventListener('input', (e) => { state.filter = e.target.value.toLowerCase(); renderDeviceList(); });

  function renderDeviceList() {
    const list = [...state.devices.values()]
      .filter((d) => !state.filter || d.name.toLowerCase().includes(state.filter) || d.imei.includes(state.filter))
      .sort((a, b) => (b.online - a.online) || a.name.localeCompare(b.name));
    const online = [...state.devices.values()].filter((d) => d.online).length;
    $('#device-counts').textContent = `${state.devices.size} matériel(s) · ${online} en ligne`;
    $('#device-list').innerHTML = list.map((d) => `
      <li data-id="${d.id}" class="${d.id === state.selectedId ? 'selected' : ''}">
        <span class="dot ${d.online ? 'online' : ''}"></span>
        <div>
          <div class="name"><span class="swatch" style="background:${esc(d.color)}"></span> ${esc(d.name)}</div>
          <div class="meta">${d.position ? `${d.position.speed} km/h · ` : 'Pas de position · '}${ago(d.lastSeen)}</div>
          <div class="meta">${d.transport.toUpperCase()} · Codec ${esc(d.codec)}${d.enabled ? '' : ' · désactivé'}${d.codecMismatch ? ' · ⚠ codec' : ''}</div>
        </div>
      </li>`).join('') || '<li class="muted">Aucun matériel</li>';
    $$('#device-list li[data-id]').forEach((li) => li.addEventListener('click', () => selectDevice(Number(li.dataset.id))));
  }

  /* ------------------------------------------------------------ */
  /* Panneau de détail                                             */
  /* ------------------------------------------------------------ */

  function selectDevice(id) {
    if (repeat.deviceId && repeat.deviceId !== id) stopRepeat();
    if (location.hash !== '#/carte' && location.hash !== '') location.hash = '#/carte';
    state.selectedId = id;
    clearHistory();
    $('#detail').classList.remove('hidden');
    renderDeviceList();
    renderDetailHeader();
    renderLive();
    setHistoryRange(24);
    loadCommands();
    const d = state.devices.get(id);
    if (d && d.position) state.map.setView([d.position.lat, d.position.lng], Math.max(state.map.getZoom(), 14));
    setTimeout(() => state.map.invalidateSize(), 0);
  }

  function closeDetail() {
    stopRepeat();
    state.selectedId = null;
    clearHistory();
    $('#detail').classList.add('hidden');
    renderDeviceList();
    setTimeout(() => state.map.invalidateSize(), 0);
  }
  $('#detail-close').addEventListener('click', closeDetail);

  $$('#detail-tabs button').forEach((b) => b.addEventListener('click', () => {
    $$('#detail-tabs button').forEach((x) => x.classList.toggle('active', x === b));
    $$('[data-tab-body]').forEach((x) => x.classList.toggle('hidden', x.dataset.tabBody !== b.dataset.tab));
  }));

  function renderDetailHeader() {
    const d = state.devices.get(state.selectedId);
    if (!d) return;
    $('#detail-name').textContent = d.name;
    $('#detail-sub').innerHTML = `${esc(d.model)} · IMEI <span class="mono">${esc(d.imei)}</span><br>
      <span class="badge ${d.online ? 'ok' : 'off'}">${d.online ? 'En ligne' : 'Hors ligne'}</span>
      <span class="badge">${d.transport.toUpperCase()} · Codec ${esc(d.codec)}</span>
      ${d.codecMismatch ? `<span class="badge warn" title="Le boîtier émet en Codec ${esc(d.lastCodec)}">⚠ reçu en Codec ${esc(d.lastCodec)}</span>` : ''}`;
  }

  function kv(rows) {
    return rows.map(([k, v]) => `<span class="k">${esc(k)}</span><span class="v">${v}</span>`).join('');
  }

  function renderLive() {
    const d = state.devices.get(state.selectedId);
    if (!d) return;
    const p = d.position;
    $('#live-summary').innerHTML = kv([
      ['Dernière donnée', `${esc(fmtDate(d.lastSeen))}`],
      ['Heure GPS', esc(fmtDate(p?.time))],
      ['Position', p ? `<a href="https://www.openstreetmap.org/?mlat=${p.lat}&mlon=${p.lng}#map=17/${p.lat}/${p.lng}" target="_blank" rel="noopener">${p.lat.toFixed(6)}, ${p.lng.toFixed(6)}</a>` : '—'],
      ['Vitesse', p ? `${p.speed} km/h` : '—'],
      ['Cap', p ? `${p.angle}°` : '—'],
      ['Altitude', p ? `${p.altitude} m` : '—'],
      ['Satellites', p ? String(p.satellites) : '—'],
      ['Adresse IP', esc(d.lastIp || '—')],
      ['Liaison', d.connected ? `${esc((d.lastTransport || '').toUpperCase())} active` : 'aucune'],
    ]);
    $('#live-io').innerHTML = d.io.length
      ? d.io.map((io) => `<tr><td><span class="io-id">#${io.id}</span>${esc(io.name)}</td><td>${esc(io.display)}</td></tr>`).join('')
      : '<tr><td class="muted">Aucune donnée IO reçue</td></tr>';
  }

  /* ------------------------------------------------------------ */
  /* Historique et relecture                                       */
  /* ------------------------------------------------------------ */

  function setHistoryRange(hours) {
    const now = Date.now();
    const f = $('#history-form');
    f.from.value = toLocalInput(now - hours * 3600 * 1000);
    f.to.value = toLocalInput(now + 60 * 1000);
    updateCsvLink();
  }
  $$('#history-form [data-range]').forEach((b) => b.addEventListener('click', () => setHistoryRange(Number(b.dataset.range))));
  $('#history-form').addEventListener('change', updateCsvLink);

  function historyQuery() {
    const f = $('#history-form');
    return `from=${new Date(f.from.value).getTime()}&to=${new Date(f.to.value).getTime()}`;
  }
  function updateCsvLink() {
    if (state.selectedId) $('#csv-link').href = `/api/devices/${state.selectedId}/positions.csv?${historyQuery()}&limit=50000`;
  }

  $('#history-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const id = state.selectedId;
    try {
      const data = await api(`/devices/${id}/positions?${historyQuery()}&limit=20000`);
      if (id !== state.selectedId) return;
      drawHistory(data.positions);
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  function haversine(a, b) {
    const R = 6371;
    const dLat = (b.lat - a.lat) * Math.PI / 180;
    const dLng = (b.lng - a.lng) * Math.PI / 180;
    const x = Math.sin(dLat / 2) ** 2 + Math.cos(a.lat * Math.PI / 180) * Math.cos(b.lat * Math.PI / 180) * Math.sin(dLng / 2) ** 2;
    return 2 * R * Math.asin(Math.sqrt(x));
  }

  function drawHistory(points) {
    clearHistory();
    const d = state.devices.get(state.selectedId);
    if (!points.length) {
      $('#history-stats').innerHTML = kv([['Résultat', 'Aucune position sur la période']]);
      return;
    }
    let dist = 0;
    let maxSpeed = 0;
    for (let i = 0; i < points.length; i++) {
      if (i) dist += haversine(points[i - 1], points[i]);
      maxSpeed = Math.max(maxSpeed, points[i].speed);
    }
    const latlngs = points.map((p) => [p.lat, p.lng]);
    L.polyline(latlngs, { color: d?.color || '#2563eb', weight: 4, opacity: 0.85 }).addTo(state.historyLayer);
    L.circleMarker(latlngs[0], { radius: 7, color: '#fff', weight: 2, fillColor: '#16a34a', fillOpacity: 1 })
      .bindTooltip(`Départ · ${fmtDate(points[0].time)}`).addTo(state.historyLayer);
    L.circleMarker(latlngs[latlngs.length - 1], { radius: 7, color: '#fff', weight: 2, fillColor: '#dc2626', fillOpacity: 1 })
      .bindTooltip(`Arrivée · ${fmtDate(points[points.length - 1].time)}`).addTo(state.historyLayer);
    // Arrêts : points à vitesse nulle avec contact coupé
    for (const p of points) {
      const ign = p.io.find((io) => io.id === 239);
      if (p.speed === 0 && ign && ign.raw === 0) {
        L.circleMarker([p.lat, p.lng], { radius: 4, color: '#64748b', weight: 1, fillOpacity: 0.6 })
          .bindTooltip(`Arrêt · ${fmtDate(p.time)}`).addTo(state.historyLayer);
      }
    }
    state.map.fitBounds(L.latLngBounds(latlngs).pad(0.15));

    $('#history-stats').innerHTML = kv([
      ['Points', String(points.length)],
      ['Distance', `${dist.toFixed(1)} km`],
      ['Vitesse max', `${maxSpeed} km/h`],
      ['Début', esc(fmtDate(points[0].time))],
      ['Fin', esc(fmtDate(points[points.length - 1].time))],
    ]);

    state.history = { points, index: 0, timer: null };
    state.history.cursor = L.circleMarker(latlngs[0], { radius: 9, color: '#fff', weight: 3, fillColor: d?.color || '#2563eb', fillOpacity: 1 }).addTo(state.historyLayer);
    const slider = $('#play-slider');
    slider.max = String(points.length - 1);
    slider.value = '0';
    $('#playback').classList.remove('hidden');
    showPlaybackPoint(0);
  }

  function showPlaybackPoint(i) {
    const h = state.history;
    if (!h) return;
    h.index = i;
    const p = h.points[i];
    h.cursor.setLatLng([p.lat, p.lng]);
    $('#play-slider').value = String(i);
    const keyIo = p.io.filter((io) => [239, 240, 66, 67, 21].includes(io.id));
    $('#play-info').innerHTML = kv([
      ['Heure', esc(fmtDate(p.time))],
      ['Vitesse', `${p.speed} km/h`],
      ['Cap', `${p.angle}°`],
      ['Satellites', String(p.satellites)],
      ...keyIo.map((io) => [io.name, esc(io.display)]),
    ]);
  }

  $('#play-slider').addEventListener('input', (e) => { stopPlayback(); showPlaybackPoint(Number(e.target.value)); });

  function stopPlayback() {
    if (state.history?.timer) clearTimeout(state.history.timer);
    if (state.history) state.history.timer = null;
    $('#play-btn').textContent = '▶ Lecture';
  }

  $('#play-btn').addEventListener('click', () => {
    const h = state.history;
    if (!h) return;
    if (h.timer) return stopPlayback();
    if (h.index >= h.points.length - 1) showPlaybackPoint(0);
    $('#play-btn').textContent = '❚❚ Pause';
    const step = () => {
      if (h.index >= h.points.length - 1) return stopPlayback();
      const speed = Number($('#play-speed').value);
      const gap = h.points[h.index + 1].time - h.points[h.index].time;
      showPlaybackPoint(h.index + 1);
      if (!state.map.getBounds().contains(h.cursor.getLatLng())) state.map.panTo(h.cursor.getLatLng());
      h.timer = setTimeout(step, Math.min(Math.max(gap / speed, 30), 1500));
    };
    step();
  });

  function clearHistory() {
    stopPlayback();
    state.history = null;
    if (state.historyLayer) state.historyLayer.clearLayers();
    $('#playback').classList.add('hidden');
    $('#history-stats').innerHTML = '';
  }
  $('#clear-history').addEventListener('click', clearHistory);

  /* ------------------------------------------------------------ */
  /* Commandes Codec 12                                            */
  /* ------------------------------------------------------------ */

  $('#command-presets').innerHTML = COMMAND_PRESETS
    .map(([c, label]) => `<button type="button" class="chip" data-cmd="${esc(c)}" title="${esc(c)}">${esc(label)}</button>`).join('');
  $$('#command-presets .chip').forEach((b) => b.addEventListener('click', () => {
    $('#command-form').command.value = b.dataset.cmd;
    $('#command-form').command.focus();
  }));

  /* ------------------------------------------------------------ */
  /* Envoi répété d'une commande (test d'actualisation)            */
  /* ------------------------------------------------------------ */

  const repeat = { timer: null, tick: null, deviceId: null, next: 0, sent: 0, skipped: 0, lastId: null };

  function stopRepeat() {
    clearTimeout(repeat.timer);
    clearInterval(repeat.tick);
    repeat.timer = repeat.tick = null;
    repeat.deviceId = null;
    $('#repeat-on').checked = false;
    $('#repeat-box').classList.remove('running');
    $('#repeat-status').textContent = 'Envoie la commande à intervalle régulier tant que cette page reste ouverte.';
  }

  function repeatStatus() {
    if (!repeat.timer) return;
    const s = Math.max(0, Math.round((repeat.next - Date.now()) / 1000));
    const d = state.devices.get(repeat.deviceId);
    $('#repeat-status').textContent = `${repeat.sent} envoi(s)${repeat.skipped ? `, ${repeat.skipped} sauté(s) (commande précédente sans réponse)` : ''}`
      + ` · prochain dans ${s} s${d && !d.connected ? ' · ⚠ boîtier non connecté : les commandes attendront sa connexion' : ''}`;
  }

  async function repeatSend() {
    const id = repeat.deviceId;
    if (!id || id !== state.selectedId) return stopRepeat();
    // Pas d'empilement : on attend que la commande précédente ait abouti
    const previous = state.commands.find((c) => c.id === repeat.lastId);
    if (previous && ['pending', 'sent'].includes(previous.status)) {
      repeat.skipped++;
    } else {
      try {
        const c = await api(`/devices/${id}/commands`, { method: 'POST', body: { command: $('#repeat-cmd').value } });
        repeat.lastId = c.id;
        repeat.sent++;
      } catch (err) {
        toast(err.message, 'error');
        return stopRepeat();
      }
    }
    if (repeat.deviceId !== id) return;
    const every = Number($('#repeat-every').value) * 1000;
    repeat.next = Date.now() + every;
    repeat.timer = setTimeout(repeatSend, every);
    repeatStatus();
  }

  $('#repeat-on').addEventListener('change', (e) => {
    if (!e.target.checked) return stopRepeat();
    if (!state.selectedId) return stopRepeat();
    repeat.deviceId = state.selectedId;
    repeat.sent = repeat.skipped = 0;
    repeat.lastId = null;
    repeat.timer = setTimeout(() => {}, 0);
    $('#repeat-box').classList.add('running');
    repeat.tick = setInterval(repeatStatus, 1000);
    repeatSend();
  });
  // Changement de commande ou d'intervalle : relance immédiate avec les nouveaux réglages
  ['#repeat-cmd', '#repeat-every'].forEach((sel) => $(sel).addEventListener('change', () => {
    if (!repeat.timer) return;
    clearTimeout(repeat.timer);
    repeatSend();
  }));
  window.addEventListener('beforeunload', stopRepeat);

  async function loadCommands() {
    const id = state.selectedId;
    const d = state.devices.get(id);
    $('#command-hint').textContent = d?.transport === 'udp'
      ? 'UDP : la commande sera transmise juste après la prochaine émission du boîtier.'
      : 'TCP : envoi immédiat si le boîtier est connecté, sinon dès sa prochaine connexion.';
    try {
      const cmds = await api(`/devices/${id}/commands`);
      if (id !== state.selectedId) return;
      state.commands = cmds;
      renderCommands();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  function renderCommands() {
    $('#command-list').innerHTML = state.commands.map((c) => {
      const [label, cls] = CMD_STATUS[c.status] || [c.status, ''];
      return `<li>
        <div class="cmd"><span class="mono">${esc(c.command)}</span><span class="badge ${cls}">${label}</span></div>
        <div class="muted small">${esc(fmtDate(c.createdAt))}${c.user ? ` · ${esc(c.user)}` : ''}
          ${c.status === 'pending' && can('send_commands') ? ` · <a href="#" data-cancel="${c.id}">annuler</a>` : ''}</div>
        ${c.response ? `<pre>${esc(c.response)}</pre>` : ''}
      </li>`;
    }).join('') || '<li class="muted">Aucune commande envoyée</li>';
    $$('[data-cancel]').forEach((a) => a.addEventListener('click', async (e) => {
      e.preventDefault();
      try { await api(`/devices/${state.selectedId}/commands/${a.dataset.cancel}`, { method: 'DELETE' }); } catch (err) { toast(err.message, 'error'); }
    }));
  }

  function onCommandEvent(c) {
    if (c.deviceId !== state.selectedId) return;
    const i = state.commands.findIndex((x) => x.id === c.id);
    if (i >= 0) state.commands[i] = c; else state.commands.unshift(c);
    renderCommands();
    if (c.status === 'answered') toast(`Réponse reçue pour « ${c.command} »`);
  }

  $('#command-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const input = e.target.command;
    try {
      await api(`/devices/${state.selectedId}/commands`, { method: 'POST', body: { command: input.value } });
      input.value = '';
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  /* ------------------------------------------------------------ */
  /* Modale                                                        */
  /* ------------------------------------------------------------ */

  /** onSubmit peut retourner une fonction : appelée après la fermeture (enchaînement d'étapes). */
  function openModal({ title, body, okLabel = 'Enregistrer', onSubmit, wide = false, hideCancel = false }) {
    const dlg = $('#modal');
    dlg.classList.toggle('wide', wide);
    $('#modal-form button[value=cancel]').classList.toggle('hidden', hideCancel);
    $('#modal-title').textContent = title;
    $('#modal-body').innerHTML = body;
    $('#modal-error').textContent = '';
    $('#modal-ok').textContent = okLabel;
    const form = $('#modal-form');
    form.onsubmit = async (e) => {
      if (e.submitter && e.submitter.value === 'cancel') return;
      e.preventDefault();
      try {
        const next = await onSubmit(new FormData(form));
        dlg.close();
        if (typeof next === 'function') next();
      } catch (err) {
        $('#modal-error').textContent = err.message;
      }
    };
    dlg.showModal();
    const first = $('#modal-body input:not([type=hidden]):not([disabled])');
    if (first) first.focus();
  }

  /* ------------------------------------------------------------ */
  /* Page Matériels                                                */
  /* ------------------------------------------------------------ */

  function renderDevicesPage() {
    renderDevicesTable();
  }

  function renderDevicesTable() {
    const rows = [...state.devices.values()].sort((a, b) => a.name.localeCompare(b.name));
    $('#devices-table').innerHTML = rows.map((d) => `<tr>
        <td><span class="swatch" style="background:${esc(d.color)}"></span></td>
        <td><strong>${esc(d.name)}</strong>${d.description ? `<div class="muted small">${esc(d.description)}</div>` : ''}</td>
        <td class="mono">${esc(d.imei)}</td>
        <td>${esc(d.model)}</td>
        <td><span class="badge">${d.transport.toUpperCase()}</span> <span class="badge">Codec ${esc(d.codec)}</span>
          ${d.codecMismatch ? `<span class="badge warn" title="Reçu en Codec ${esc(d.lastCodec)}">⚠</span>` : ''}</td>
        <td>${esc(ago(d.lastSeen))}</td>
        <td>${!d.enabled ? '<span class="badge danger">Désactivé</span>' : d.online ? '<span class="badge ok">En ligne</span>' : '<span class="badge off">Hors ligne</span>'}</td>
        <td class="actions">
          <button class="btn small" data-locate="${d.id}">Localiser</button>
          ${can('edit_devices') ? `<button class="btn small" data-edit="${d.id}">Modifier</button>` : ''}
          ${can('manage_devices') ? `<button class="btn small danger" data-del="${d.id}">Supprimer</button>` : ''}
        </td>
      </tr>`).join('') || `<tr><td colspan="8" class="muted">Aucun matériel${can('manage_devices') ? '. Cliquez sur « Ajouter un matériel »' : ' attribué à votre compte'}.</td></tr>`;
    $$('[data-locate]').forEach((b) => b.addEventListener('click', () => { location.hash = '#/carte'; selectDevice(Number(b.dataset.locate)); }));
    $$('[data-edit]').forEach((b) => b.addEventListener('click', () => deviceForm(state.devices.get(Number(b.dataset.edit)))));
    $$('[data-del]').forEach((b) => b.addEventListener('click', async () => {
      const d = state.devices.get(Number(b.dataset.del));
      if (!confirm(`Supprimer « ${d.name} » et tout son historique ?`)) return;
      try {
        await api(`/devices/${d.id}`, { method: 'DELETE' });
        state.devices.delete(d.id);
        refreshAll();
        toast('Matériel supprimé');
      } catch (err) { toast(err.message, 'error'); }
    }));
  }

  $('#add-device-btn').addEventListener('click', () => deviceForm(null));

  function deviceForm(device, preset = {}) {
    const d = device || { name: '', imei: preset.imei || '', model: 'FMM920', transport: preset.transport || 'tcp', codec: '8E', phone: '', description: '', color: '#2563eb', enabled: true };
    const codecs = state.server.codecs;
    const transports = state.server.transports;
    openModal({
      title: device ? `Modifier « ${device.name} »` : 'Ajouter un matériel',
      body: `
        <div class="grid">
          <label>Nom <input name="name" value="${esc(d.name)}" maxlength="100" required placeholder="ex. Camion 12"></label>
          <label>IMEI <input name="imei" value="${esc(d.imei)}" pattern="\\d{15}" maxlength="15" inputmode="numeric" required placeholder="15 chiffres"></label>
          <label>Modèle <input name="model" value="${esc(d.model)}" maxlength="50"></label>
          <label>N° de carte SIM <input name="phone" value="${esc(d.phone || '')}" maxlength="30" placeholder="+33…"></label>
          <label>Transport
            <select name="transport">${transports.map((t) => `<option value="${t.id}" ${t.id === d.transport ? 'selected' : ''}>${t.label}</option>`).join('')}</select>
            <span class="hint" id="transport-hint"></span>
          </label>
          <label>Codec de données
            <select name="codec">${codecs.map((c) => `<option value="${c.id}" ${c.id === d.codec ? 'selected' : ''}>${c.label}</option>`).join('')}</select>
            <span class="hint" id="codec-hint"></span>
          </label>
          <label>Couleur <input type="color" name="color" value="${esc(d.color)}"></label>
          <label class="inline"><input type="checkbox" name="enabled" ${d.enabled ? 'checked' : ''}> Actif (accepter les données)</label>
        </div>
        <label>Description <textarea name="description" rows="2" maxlength="500">${esc(d.description || '')}</textarea></label>
        <p class="hint">Le boîtier doit être configuré avec le même transport : une connexion dans un autre protocole sera refusée et listée dans « Connexions refusées ».</p>`,
      onSubmit: async (f) => {
        const body = {
          name: f.get('name'), imei: f.get('imei'), model: f.get('model'), phone: f.get('phone'),
          transport: f.get('transport'), codec: f.get('codec'), color: f.get('color'),
          description: f.get('description'), enabled: f.get('enabled') === 'on',
        };
        const saved = device
          ? await api(`/devices/${device.id}`, { method: 'PUT', body })
          : await api('/devices', { method: 'POST', body });
        state.devices.set(saved.id, saved);
        refreshAll();
        if (!$('#view-failures').classList.contains('hidden')) renderFailuresPage();
        toast(device ? 'Matériel mis à jour' : 'Matériel ajouté');
      },
    });
    const form = $('#modal-form');
    const hints = () => {
      $('#transport-hint').textContent = transports.find((t) => t.id === form.transport.value)?.description || '';
      $('#codec-hint').textContent = codecs.find((c) => c.id === form.codec.value)?.description || '';
    };
    form.transport.addEventListener('change', hints);
    form.codec.addEventListener('change', hints);
    hints();
  }

  /* ------------------------------------------------------------ */
  /* Page Connexions échouées                                      */
  /* ------------------------------------------------------------ */

  const failuresState = { kind: '', unseen: 0, timer: null, flashId: null };

  function setUnseenFailures(n) {
    failuresState.unseen = n;
    const b = $('#failures-badge');
    b.textContent = n > 99 ? '99+' : String(n);
    b.classList.toggle('hidden', n === 0);
  }

  function onFailureEvent(f) {
    if ($('#view-failures').classList.contains('hidden')) {
      setUnseenFailures(failuresState.unseen + 1);
      return;
    }
    // Regroupe les mises à jour rapprochées (sondes répétées)
    failuresState.flashId = f.id;
    clearTimeout(failuresState.timer);
    failuresState.timer = setTimeout(renderFailuresPage, 400);
  }

  function failureQuery() {
    const q = new URLSearchParams({ hours: $('#failures-hours').value });
    if ($('#failures-transport').value) q.set('transport', $('#failures-transport').value);
    if (failuresState.kind) q.set('kind', failuresState.kind);
    return q.toString();
  }

  async function renderFailuresPage() {
    let data;
    try {
      data = await api(`/connection-failures?${failureQuery()}`);
    } catch (err) {
      toast(err.message, 'error');
      return;
    }
    const hints = Object.fromEntries(data.kinds.map((k) => [k.id, k]));
    const total = data.summary.reduce((a, s) => a + s.attempts, 0);
    const origins = data.summary.reduce((a, s) => a + s.addresses, 0);

    // Cartes de synthèse (cliquables pour filtrer par type)
    $('#failures-summary').innerHTML = [
      `<button class="summary-card ${failuresState.kind ? '' : 'active'}" data-kind="">
         <div class="n">${total}</div><div class="l">Toutes les causes</div>
         <div class="s">${origins} origine(s)</div></button>`,
      ...data.summary.map((s) => `<button class="summary-card ${failuresState.kind === s.kind ? 'active' : ''}" data-kind="${esc(s.kind)}" title="${esc(hints[s.kind]?.hint || '')}">
         <div class="n">${s.attempts}</div><div class="l">${esc(s.label)}</div>
         <div class="s">${s.addresses} origine(s) · ${esc(ago(s.last_seen))}</div></button>`),
    ].join('');
    $$('#failures-summary .summary-card').forEach((b) => b.addEventListener('click', () => {
      failuresState.kind = b.dataset.kind;
      renderFailuresPage();
    }));

    $('#failures-table').innerHTML = data.items.map((f) => {
      const device = f.imei ? [...state.devices.values()].find((d) => d.imei === f.imei) : null;
      let action = '';
      if (f.kind === 'unknown_imei' && !device && can('manage_devices')) {
        action = `<button class="btn small primary" data-fadopt="${esc(f.imei)}" data-transport="${esc(f.transport)}">Ajouter</button>`;
      } else if (device && ['transport_mismatch', 'disabled'].includes(f.kind) && can('edit_devices')) {
        action = `<button class="btn small" data-fedit="${device.id}">Modifier la fiche</button>`;
      } else if (f.kind === 'login_locked' && f.lockedUntil && can('admin')) {
        action = `<button class="btn small primary" data-funlock="${f.id}">Débloquer</button>`;
      }
      const lockInfo = f.kind === 'login_locked'
        ? `<div class="hint">${f.lockedUntil ? `<span class="badge danger">Bloqué jusqu'à ${esc(new Date(f.lockedUntil).toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' }))}</span>` : '<span class="badge off">Blocage terminé</span>'}</div>`
        : '';
      const who = f.transport === 'web'
        ? (f.username ? `<span class="mono">${esc(f.username)}</span><div class="muted small">compte (identifiant saisi)</div>` : '<span class="muted">—</span>')
        : f.imei ? `<span class="mono">${esc(f.imei)}</span>${device ? `<div class="muted small">${esc(device.name)}</div>` : ''}` : '<span class="muted">—</span>';
      return `<tr data-id="${f.id}" class="${f.id === failuresState.flashId ? 'flash' : ''}">
        <td>${esc(fmtDate(f.lastSeen))}<div class="muted small">${esc(ago(f.lastSeen))}</div></td>
        <td><span class="badge k-${esc(f.kind)}">${esc(f.label)}</span></td>
        <td><span class="mono">${esc(f.address)}</span><div class="muted small">${esc(f.transport.toUpperCase())}${f.lastPort ? ` · port source ${f.lastPort}` : ''}</div></td>
        <td>${who}</td>
        <td class="detail">${esc(f.message)}${lockInfo}
          ${f.hint ? `<div class="hint">${esc(f.hint)}</div>` : ''}
          ${f.sample ? `<details><summary>Octets reçus</summary><div class="hex">${esc(f.sample)}</div></details>` : ''}</td>
        <td>${f.attempts}<div class="muted small">depuis ${esc(fmtDate(f.firstSeen))}</div></td>
        <td class="actions">${action}<button class="btn small ghost" data-fdel="${f.id}" title="Retirer de la liste">✕</button></td>
      </tr>`;
    }).join('') || `<tr><td colspan="7" class="muted">Aucune connexion échouée sur la période${failuresState.kind ? ' pour ce type' : ''}.</td></tr>`;
    failuresState.flashId = null;

    $$('[data-fadopt]').forEach((b) => b.addEventListener('click', () => deviceForm(null, { imei: b.dataset.fadopt, transport: b.dataset.transport })));
    $$('[data-fedit]').forEach((b) => b.addEventListener('click', () => deviceForm(state.devices.get(Number(b.dataset.fedit)))));
    $$('[data-fdel]').forEach((b) => b.addEventListener('click', async () => {
      try {
        await api(`/connection-failures/${b.dataset.fdel}`, { method: 'DELETE' });
        renderFailuresPage();
      } catch (err) { toast(err.message, 'error'); }
    }));
    $$('[data-funlock]').forEach((b) => b.addEventListener('click', async () => {
      try {
        await api(`/connection-failures/${b.dataset.funlock}/unlock`, { method: 'POST' });
        toast('Connexion débloquée (compte et adresse)');
        renderFailuresPage();
      } catch (err) { toast(err.message, 'error'); }
    }));
  }

  $('#failures-hours').addEventListener('change', renderFailuresPage);
  $('#failures-transport').addEventListener('change', renderFailuresPage);
  $('#failures-clear').addEventListener('click', async () => {
    const what = failuresState.kind ? 'toutes les entrées de ce type' : 'tout le journal des connexions échouées';
    if (!confirm(`Effacer ${what} ?`)) return;
    try {
      const q = failuresState.kind ? `?kind=${encodeURIComponent(failuresState.kind)}` : '';
      await api(`/connection-failures${q}`, { method: 'DELETE' });
      renderFailuresPage();
    } catch (err) { toast(err.message, 'error'); }
  });


  /* ------------------------------------------------------------ */
  /* Page Utilisateurs                                             */
  /* ------------------------------------------------------------ */

  /** Badges des droits d'un compte. */
  function userRightsHtml(u) {
    if (u.role === 'admin') return '<span class="badge ok">Tous les droits</span>';
    const list = PERMS.filter((p) => u.permissions[p.id]);
    if (!list.length) return '<span class="badge off">Lecture seule</span>';
    return `<div class="perm-badges">${list.map((p) => `<span class="badge" title="${esc(p.hint)}">${esc(p.short)}</span>`).join('')}</div>`;
  }

  /** Trackers visibles par un compte. */
  function userAccessHtml(u) {
    if (u.role === 'admin' || u.permissions.all_devices) return 'Tous les trackers';
    const names = u.deviceIds.map((id) => state.devices.get(id)?.name).filter(Boolean);
    const n = u.deviceIds.length;
    if (!n) return '<span class="muted">Aucun tracker</span>';
    return `<span title="${esc(names.join(', '))}">${n} tracker${n > 1 ? 's' : ''}</span>`;
  }

  const fmtTime = (t) => new Date(t).toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' });

  /** Double authentification et blocage de connexion d'un compte. */
  function userSecurityHtml(u) {
    const tfa = u.twoFactor
      ? `<span class="badge ok" title="${u.recoveryCodesLeft} code(s) de secours restant(s)">2FA activée</span>`
      : '<span class="badge warn" title="Configuration demandée à la prochaine connexion">2FA à configurer</span>';
    const lock = u.lockedUntil ? `<span class="badge danger" title="Trop d'échecs de connexion">Bloqué jusqu'à ${esc(fmtTime(u.lockedUntil))}</span>` : '';
    return `<div class="perm-badges">${tfa}${lock}</div>`;
  }

  async function renderUsersPage() {
    try {
      const users = await api('/users');
      $('#users-table').innerHTML = users.map((u) => `<tr>
          <td><strong>${esc(u.username)}</strong>${u.id === state.user.id ? ' <span class="muted small">(vous)</span>' : ''}</td>
          <td><span class="badge ${u.role === 'admin' ? 'role-admin' : ''}">${esc(ROLE_LABEL[u.role] || u.role)}</span></td>
          <td>${userRightsHtml(u)}</td>
          <td>${userAccessHtml(u)}</td>
          <td>${userSecurityHtml(u)}</td>
          <td>${esc(fmtDate(u.createdAt))}</td>
          <td>${esc(fmtDate(u.lastLogin))}</td>
          <td class="actions">
            <button class="btn small" data-uedit="${u.id}">Modifier</button>
            ${u.lockedUntil ? `<button class="btn small primary" data-uunlock="${u.id}">Débloquer</button>` : ''}
            ${u.twoFactor ? `<button class="btn small" data-u2fa="${u.id}">Réinitialiser la 2FA</button>` : ''}
            ${u.id !== state.user.id ? `<button class="btn small danger" data-udel="${u.id}">Supprimer</button>` : ''}
          </td></tr>`).join('');
      $$('[data-uedit]').forEach((b) => b.addEventListener('click', () => userForm(users.find((u) => u.id === Number(b.dataset.uedit)))));
      $$('[data-udel]').forEach((b) => b.addEventListener('click', async () => {
        const u = users.find((x) => x.id === Number(b.dataset.udel));
        if (!confirm(`Supprimer l'utilisateur « ${u.username} » ?`)) return;
        try { await api(`/users/${u.id}`, { method: 'DELETE' }); renderUsersPage(); } catch (err) { toast(err.message, 'error'); }
      }));
      $$('[data-u2fa]').forEach((b) => b.addEventListener('click', async () => {
        const u = users.find((x) => x.id === Number(b.dataset.u2fa));
        const self = u.id === state.user.id;
        if (!confirm(`Réinitialiser la double authentification de « ${u.username} » ?\n\n`
          + `${self ? 'Vous serez déconnecté et devrez' : 'Ses sessions seront fermées et il devra'} reconfigurer une application `
          + `d'authentification à la prochaine connexion. Ses codes de secours seront invalidés.`)) return;
        try {
          await api(`/users/${u.id}/reset-2fa`, { method: 'POST' });
          toast(`2FA de « ${u.username} » réinitialisée`);
          renderUsersPage();
        } catch (err) { toast(err.message, 'error'); }
      }));
      $$('[data-uunlock]').forEach((b) => b.addEventListener('click', async () => {
        const u = users.find((x) => x.id === Number(b.dataset.uunlock));
        try {
          await api(`/users/${u.id}/unlock`, { method: 'POST' });
          toast(`« ${u.username} » débloqué`);
          renderUsersPage();
        } catch (err) { toast(err.message, 'error'); }
      }));
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  $('#add-user-btn').addEventListener('click', () => userForm(null));

  function userForm(user) {
    const u = user || { role: 'user', permissions: {}, deviceIds: [] };
    const assigned = new Set(u.deviceIds);
    const devices = [...state.devices.values()].sort((a, b) => a.name.localeCompare(b.name));
    const roleOptions = Object.entries(ROLE_LABEL)
      .map(([k, v]) => `<option value="${k}" ${k === u.role ? 'selected' : ''}>${v}</option>`).join('');
    openModal({
      title: user ? `Modifier « ${user.username} »` : 'Ajouter un utilisateur',
      wide: true,
      body: `
        <div class="grid">
          ${user
            ? `<label>Identifiant <input value="${esc(user.username)}" disabled></label>`
            : '<label>Identifiant <input name="username" required minlength="3" maxlength="50" autocomplete="off"></label>'}
          <label>${user ? 'Nouveau mot de passe' : 'Mot de passe'}
            <input name="password" type="password" minlength="8" autocomplete="new-password" ${user ? 'placeholder="Laisser vide pour ne pas changer"' : 'required'}></label>
        </div>
        <label>Rôle <select name="role">${roleOptions}</select>
          <span class="hint" id="role-hint"></span></label>
        <div id="user-rights" class="user-rights">
          <fieldset class="perm-list">
            <legend>Permissions <span class="hint">— sans aucune case : lecture seule (carte, historique, IO, export CSV)</span></legend>
            ${PERMS.map((p) => `<label class="perm-item">
                <input type="checkbox" name="perm_${p.id}" ${u.permissions[p.id] ? 'checked' : ''}>
                <span><b>${esc(p.label)}</b><span class="hint">${esc(p.hint)}</span></span>
              </label>`).join('')}
          </fieldset>
          <fieldset class="perm-list">
            <legend>Trackers accessibles</legend>
            <label class="perm-item">
              <input type="checkbox" name="perm_all_devices" ${u.permissions.all_devices ? 'checked' : ''}>
              <span><b>Accès à tous les trackers</b><span class="hint">Y compris ceux ajoutés plus tard. Sinon, seulement les trackers cochés ci-dessous.</span></span>
            </label>
            <div id="device-pick" class="device-pick">
              <div class="row">
                <input type="search" id="device-pick-search" placeholder="Rechercher (nom ou IMEI)…" autocomplete="off">
                <button type="button" class="btn small" id="device-pick-all">Tout cocher</button>
                <button type="button" class="btn small" id="device-pick-none">Tout décocher</button>
              </div>
              <ul class="device-pick-list" id="device-pick-list">
                ${devices.map((d) => `<li data-search="${esc(`${d.name} ${d.imei}`.toLowerCase())}">
                    <label class="inline"><input type="checkbox" name="device" value="${d.id}" ${assigned.has(d.id) ? 'checked' : ''}>
                      <span class="swatch" style="background:${esc(d.color)}"></span>
                      <span>${esc(d.name)}</span> <span class="mono muted">${esc(d.imei)}</span></label>
                  </li>`).join('') || '<li class="muted">Aucun matériel enregistré.</li>'}
              </ul>
              <p class="hint" id="device-pick-count"></p>
            </div>
          </fieldset>
        </div>`,
      onSubmit: async (f) => {
        const body = { role: f.get('role'), password: f.get('password') };
        if (body.role === 'user') {
          body.permissions = Object.fromEntries([...PERMS.map((p) => p.id), 'all_devices'].map((id) => [id, f.get(`perm_${id}`) === 'on']));
          body.deviceIds = f.getAll('device').map(Number);
        }
        if (user) await api(`/users/${user.id}`, { method: 'PUT', body });
        else await api('/users', { method: 'POST', body: { ...body, username: f.get('username') } });
        renderUsersPage();
        toast('Utilisateur enregistré');
      },
    });

    const form = $('#modal-form');
    const items = () => $$('#device-pick-list li[data-search]');
    const count = () => {
      const n = $$('#device-pick-list input[name=device]:checked').length;
      $('#device-pick-count').textContent = `${n} tracker${n > 1 ? 's' : ''} sélectionné${n > 1 ? 's' : ''} sur ${devices.length}`;
    };
    const sync = () => {
      const isAdmin = form.role.value === 'admin';
      $('#user-rights').classList.toggle('hidden', isAdmin);
      $('#role-hint').textContent = isAdmin
        ? 'Tous les droits sur tous les trackers, et gestion des utilisateurs.'
        : 'Lecture seule sur ses trackers, plus les permissions cochées ci-dessous.';
      $('#device-pick').classList.toggle('hidden', form.perm_all_devices.checked);
    };
    form.role.addEventListener('change', sync);
    form.perm_all_devices.addEventListener('change', sync);
    const search = $('#device-pick-search');
    search.addEventListener('input', () => {
      const q = search.value.trim().toLowerCase();
      items().forEach((li) => li.classList.toggle('hidden', !!q && !li.dataset.search.includes(q)));
    });
    // Entrée dans la recherche ne doit pas valider le formulaire
    search.addEventListener('keydown', (e) => { if (e.key === 'Enter') e.preventDefault(); });
    // Tout cocher / décocher : agit sur les trackers affichés (filtrés par la recherche)
    const setVisible = (checked) => {
      items().filter((li) => !li.classList.contains('hidden')).forEach((li) => { $('input', li).checked = checked; });
      count();
    };
    $('#device-pick-all').addEventListener('click', () => setVisible(true));
    $('#device-pick-none').addEventListener('click', () => setVisible(false));
    $('#device-pick-list').addEventListener('change', count);
    sync();
    count();
  }

  /* ------------------------------------------------------------ */
  /* Page Paramètres                                               */
  /* ------------------------------------------------------------ */

  /** Carte « Double authentification » des paramètres. */
  async function renderTwoFactorCard() {
    try {
      const st = await api('/auth/2fa');
      const n = st.recoveryCodesLeft;
      $('#twofa-status').innerHTML = kv([
        ['État', st.enabled ? '<span class="badge ok">Activée</span>' : '<span class="badge warn">À configurer</span>'],
        ['Codes de secours restants', `<span class="badge ${n === 0 ? 'danger' : n <= 3 ? 'warn' : ''}">${n} sur 10</span>`],
      ]);
    } catch (err) {
      $('#twofa-status').textContent = err.message;
    }
  }

  /** Fenêtre affichant des codes de secours tout juste générés (une seule fois). */
  function showRecoveryModal(codes, title) {
    openModal({
      title,
      body: `<div id="modal-recovery"></div>
        <label class="inline confirm-kept"><input type="checkbox" name="kept" required> J'ai conservé mes codes de secours</label>`,
      okLabel: 'Terminé',
      hideCancel: true,
      onSubmit: async () => { renderTwoFactorCard(); },
    });
    recoveryPanel($('#modal-recovery'), codes, state.user.username);
  }

  $('#twofa-regen').addEventListener('click', () => openModal({
    title: 'Nouveaux codes de secours',
    body: `<p class="muted small">Les codes de secours actuels seront invalidés. Saisissez le code à 6 chiffres affiché par votre
        application d'authentification.</p>
      <label>Code de l'application <input name="code" class="code-input" autocomplete="one-time-code" inputmode="numeric"
        pattern="[0-9 ]{6,7}" maxlength="7" placeholder="123456" required></label>`,
    okLabel: 'Générer',
    onSubmit: async (f) => {
      const r = await api('/auth/2fa/recovery-codes', { method: 'POST', body: { code: cleanCode(f.get('code')) } });
      return () => showRecoveryModal(r.recoveryCodes, 'Vos nouveaux codes de secours');
    },
  }));

  $('#twofa-reconfigure').addEventListener('click', () => openModal({
    title: 'Changer de téléphone / d\'application',
    body: `<p class="muted small">Pour associer une nouvelle application d'authentification, confirmez votre identité. Si vous n'avez
        plus l'ancien téléphone, utilisez un code de secours.</p>
      <label>Mot de passe <input type="password" name="password" autocomplete="current-password" required></label>
      <label>Code actuel (application) ou code de secours <input name="code" autocomplete="off" maxlength="11" placeholder="123456 ou xxxx-xxxx" required></label>`,
    okLabel: 'Continuer',
    onSubmit: async (f) => {
      const raw = String(f.get('code') || '').trim();
      const r = await api('/auth/2fa/reconfigure', { method: 'POST', body: { password: f.get('password'), code: /^[\d\s]+$/.test(raw) ? cleanCode(raw) : raw } });
      const openSetupStep = () => openModal({
        title: 'Nouvelle application d\'authentification',
        wide: true,
        body: `<p class="muted small">Dans la nouvelle application (Google Authenticator, Microsoft Authenticator…), ajoutez un compte
            en scannant ce QR code. L'ancienne application cessera de fonctionner après validation.</p>
          <div class="setup-inline">
            <div class="qr-frame"></div>
            <div class="setup-key-box">
              <span class="muted small" data-setup-intro></span>
              <div class="row"><code class="setup-key" data-setup-key></code><button type="button" class="btn small" data-setup-copy>Copier</button></div>
            </div>
          </div>
          <label>Code affiché par la nouvelle application <input name="code" class="code-input" autocomplete="one-time-code"
            inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" placeholder="123456" required></label>`,
        okLabel: 'Valider',
        onSubmit: async (f2) => {
          const c = await api('/auth/2fa/reconfigure/confirm', { method: 'POST', body: { challenge: r.challenge, code: cleanCode(f2.get('code')) } });
          toast('Nouvelle application d\'authentification enregistrée');
          return () => showRecoveryModal(c.recoveryCodes, 'Vos nouveaux codes de secours');
        },
      });
      return () => {
        openSetupStep();
        fillSetup($('#modal-body'), r);
      };
    },
  }));

  function renderSettingsPage() {
    renderTwoFactorCard();
    const s = state.server;
    const host = s.publicHost || location.hostname;
    $('#server-info').innerHTML = kv([
      ['Adresse publique', `<span class="mono">${esc(host)}</span>`],
      ['Récepteur TCP', s.tcp.enabled ? `<span class="badge ok">port ${s.tcp.port}</span>` : '<span class="badge off">désactivé</span>'],
      ['Récepteur UDP', s.udp.enabled ? `<span class="badge ok">port ${s.udp.port}</span>` : '<span class="badge off">désactivé</span>'],
      ['Hors ligne après', `${Math.round(s.offlineAfterSeconds / 60)} min sans données`],
      ['Conservation', s.retentionDays ? `${s.retentionDays} jours` : 'illimitée'],
    ]);
    $('#configurator-guide').innerHTML = `<div class="guide">
      <ol>
        <li>Connecter le FMM920 en USB et ouvrir <b>Teltonika Configurator</b>.</li>
        <li><b>GPRS → Server Settings</b> :
          Domain <code>${esc(host)}</code>,
          Port <code>${s.tcp.port}</code> (TCP) ou <code>${s.udp.port}</code> (UDP),
          Protocol <code>TCP</code> ou <code>UDP</code> — identique au transport choisi pour le matériel.</li>
        <li><b>GPRS</b> : renseigner l'APN de la carte SIM (et identifiants si nécessaires).</li>
        <li><b>System → Data Protocol</b> : <code>Codec 8</code> ou <code>Codec 8 Extended</code>, identique au codec choisi dans la fiche matériel.</li>
        <li><b>Data Acquisition</b> : régler les périodes / distances / angles d'enregistrement selon le mode (Home, Roaming, Unknown).</li>
        <li><b>I/O</b> : activer les éléments à remonter (Ignition, Movement, External Voltage, GSM Signal…).</li>
        <li>Enregistrer la configuration, puis ajouter le matériel ici avec son IMEI (15 chiffres, étiquette du boîtier).</li>
      </ol>
      <p class="muted small">Configuration à distance par SMS (si le mot de passe SMS est vide, commencer par deux espaces) :<br>
        <code>&nbsp;&nbsp;setparam 2004:${esc(host)};2005:${s.tcp.port};2006:0</code> (0 = TCP, 1 = UDP)</p>
      <p class="muted small">Si un matériel affiche « ⚠ codec », le boîtier émet dans un codec différent de celui de sa fiche : les données sont tout de même décodées, mais vérifiez la configuration.</p>
    </div>`;
  }

  $('#password-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const f = new FormData(e.target);
    $('#password-error').textContent = '';
    try {
      await api('/auth/password', { method: 'POST', body: { current: f.get('current'), next: f.get('next') } });
      e.target.reset();
      toast('Mot de passe modifié');
    } catch (err) {
      $('#password-error').textContent = err.message;
    }
  });

  /* ------------------------------------------------------------ */
  /* Démarrage                                                     */
  /* ------------------------------------------------------------ */

  setInterval(() => { if (state.user) renderDeviceList(); }, 30000);

  api('/auth/me').then(({ user }) => boot(user)).catch(() => showLogin());
})();
