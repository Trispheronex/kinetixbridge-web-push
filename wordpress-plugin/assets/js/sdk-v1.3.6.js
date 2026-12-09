(function () {
  'use strict';
  var SDK_VERSION = '1.3.6';
  var scriptEl = document.currentScript || document.querySelector('script[data-site-key]');
  var SITE_KEY = scriptEl ? (scriptEl.getAttribute('data-site-key') || '').trim() : '';
  var rawOrigin = (scriptEl && scriptEl.getAttribute('data-api-origin')) ? scriptEl.getAttribute('data-api-origin').trim() : 'https://kinetixbridge.com';
  while (rawOrigin.length > 1 && rawOrigin.charAt(rawOrigin.length - 1) === '/') {
    rawOrigin = rawOrigin.slice(0, -1);
  }
  var API_ORIGIN = rawOrigin;
  var WIDGET_MODE = (scriptEl && scriptEl.getAttribute('data-mode')) || 'push_prompt';
  var SW_PATH = (scriptEl && scriptEl.getAttribute('data-sw-path')) || '/sw.js';
  var EPHEMERAL_MODE = scriptEl && scriptEl.getAttribute('data-ephemeral-session') === 'true';
  var CONSENT_REQUIRED = scriptEl && scriptEl.getAttribute('data-consent-required') === 'true';
  var AUCTION_TIMEOUT_MS = parseInt((scriptEl && scriptEl.getAttribute('data-auction-timeout')) || '1800', 10) || 1800;

  var PATH_CONFIG = '/v1/public/config/';
  var PATH_SUBSCRIBE = '/v1/public/subscribe';
  var PATH_GAP_BID = '/v1/public/gap-bid';
  var PATH_PRIVACY_OPTOUT = '/v1/public/privacy-optout';
  var PATH_CLICK_PREFIX = '/v1/public/click/';

  var memoryToken = null;
  var explicitConsent = (window.KinetixBridgeConsent === true);

  function isGpcActive() {
    return Boolean(navigator && navigator.globalPrivacyControl === true);
  }

  function isHex36(val) {
    if (typeof val !== 'string' || val.length !== 36) { return false; }
    for (var i = 0; i < 36; i++) {
      var c = val.charCodeAt(i);
      var ok = (c >= 48 && c <= 57) || (c >= 97 && c <= 102);
      if (!ok) { return false; }
    }
    return true;
  }

  function safeStorageGet(store, key) {
    try {
      return store ? store.getItem(key) : null;
    } catch (_e) {
      return null;
    }
  }

  function safeStorageSet(store, key, val) {
    try {
      if (store) { store.setItem(key, val); return true; }
    } catch (_e) {}
    return false;
  }

  function safeStorageRemove(store, key) {
    try {
      if (store) { store.removeItem(key); }
    } catch (_e) {}
  }

  function isOptedOut() {
    if (isGpcActive()) { return true; }
    var local = typeof window.localStorage !== 'undefined' ? window.localStorage : null;
    return safeStorageGet(local, '_kb_ccpa_optout') === '1';
  }

  function csprngHex18() {
    if (!window.crypto || typeof window.crypto.getRandomValues !== 'function') {
      return null;
    }
    var bytes = new Uint8Array(18);
    window.crypto.getRandomValues(bytes);
    var out = '';
    for (var i = 0; i < bytes.length; i++) {
      out += ('0' + bytes[i].toString(16)).slice(-2);
    }
    return out;
  }

  function purgeAllVisitorTokens() {
    var local = typeof window.localStorage !== 'undefined' ? window.localStorage : null;
    var session = typeof window.sessionStorage !== 'undefined' ? window.sessionStorage : null;
    var existing = safeStorageGet(local, '_am_vhash_v1') || safeStorageGet(session, '_am_vhash_v1') || memoryToken;
    safeStorageRemove(local, '_am_vhash_v1');
    safeStorageRemove(session, '_am_vhash_v1');
    memoryToken = null;
    return isHex36(existing) ? existing : null;
  }

  function getOrCreateVisitorHash() {
    var local = typeof window.localStorage !== 'undefined' ? window.localStorage : null;
    var session = typeof window.sessionStorage !== 'undefined' ? window.sessionStorage : null;
    if (isOptedOut() || (CONSENT_REQUIRED && !explicitConsent)) {
      purgeAllVisitorTokens();
      return null;
    }
    var targetStore = EPHEMERAL_MODE ? session : local;
    var existing = safeStorageGet(targetStore, '_am_vhash_v1');
    if (isHex36(existing)) {
      return existing;
    }
    if (memoryToken) {
      return memoryToken;
    }
    var fresh = csprngHex18();
    if (!fresh) {
      return null;
    }
    if (!safeStorageSet(targetStore, '_am_vhash_v1', fresh)) {
      memoryToken = fresh;
    }
    return fresh;
  }

  function urlBase64ToUint8Array(base64String) {
    var padding = '='.repeat((4 - (base64String.length % 4)) % 4);
    var base64 = (base64String + padding).split('-').join('+').split('_').join('/');
    var rawData = window.atob(base64);
    var outputArray = new Uint8Array(rawData.length);
    for (var i = 0; i < rawData.length; ++i) {
      outputArray[i] = rawData.charCodeAt(i);
    }
    return outputArray;
  }

  function isSafeHttpsDestination(rawUrl) {
    if (typeof rawUrl !== 'string' || rawUrl.indexOf('\\') !== -1 || rawUrl.indexOf('\0') !== -1 || rawUrl.indexOf('/..') !== -1) {
      return false;
    }
    try {
      var u = new URL(rawUrl, window.location.origin);
      if (u.protocol !== 'https:' || u.username !== '' || u.password !== '' || u.pathname.indexOf('/..') !== -1) { return false; }
      if (u.origin === window.location.origin) { return true; }
      if (u.hostname === 'kinetixbridge.com' && u.pathname.indexOf(PATH_CLICK_PREFIX) === 0 && u.search === '') { return true; }
    } catch (_e) {}
    return false;
  }

  function syncServerOptOut(optOutBool, vhashOverride) {
    return fetch(API_ORIGIN + PATH_PRIVACY_OPTOUT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        site_key: SITE_KEY || 'global',
        visitor_hash: vhashOverride || null,
        opt_out: Boolean(optOutBool),
        gpc: isGpcActive() ? 1 : 0
      })
    }).catch(function () { return null; });
  }

  window.KinetixBridge = {
    version: SDK_VERSION,
    optOutSaleShare: function () {
      var local = typeof window.localStorage !== 'undefined' ? window.localStorage : null;
      var prev = purgeAllVisitorTokens();
      safeStorageSet(local, '_kb_ccpa_optout', '1');
      return syncServerOptOut(true, prev);
    },
    optIn: function () {
      var local = typeof window.localStorage !== 'undefined' ? window.localStorage : null;
      safeStorageRemove(local, '_kb_ccpa_optout');
      return syncServerOptOut(false, null);
    },
    setConsent: function (granted) {
      explicitConsent = Boolean(granted);
      window.KinetixBridgeConsent = explicitConsent;
      if (!explicitConsent) {
        var prev = purgeAllVisitorTokens();
        if ('serviceWorker' in navigator) {
          navigator.serviceWorker.getRegistration(SW_PATH).then(function (reg) {
            if (reg && reg.pushManager) {
              return reg.pushManager.getSubscription().then(function (sub) {
                return sub ? sub.unsubscribe() : false;
              });
            }
            return false;
          }).catch(function () {});
        }
        return syncServerOptOut(true, prev);
      }
      return null;
    },
    getPrivacyStatus: function () {
      return {
        version: SDK_VERSION,
        gpcActive: isGpcActive(),
        optedOut: isOptedOut(),
        ephemeralSession: Boolean(EPHEMERAL_MODE),
        consentRequired: Boolean(CONSENT_REQUIRED),
        consentGranted: Boolean(explicitConsent)
      };
    }
  };

  if (!SITE_KEY) { return; }

  function registerPush(vapidPublicKey) {
    if (WIDGET_MODE === 'companion_backfill' || WIDGET_MODE === 'chat_shield') { return; }
    if (CONSENT_REQUIRED && !explicitConsent) { return; }
    if (!('serviceWorker' in navigator) || !('PushManager' in window) || !vapidPublicKey) { return; }

    navigator.serviceWorker.register(SW_PATH, { scope: '/' }).then(function (reg) {
      return Notification.requestPermission().then(function (perm) {
        if (perm !== 'granted') { return null; }
        return reg.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: urlBase64ToUint8Array(vapidPublicKey)
        });
      });
    }).then(function (sub) {
      if (!sub) { return; }
      var subJson = sub.toJSON();
      var tz = 'UTC';
      try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch (_e) {}
      return fetch(API_ORIGIN + PATH_SUBSCRIBE, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          site_key: SITE_KEY,
          endpoint: subJson.endpoint,
          keys: subJson.keys || {},
          timezone: tz,
          visitor_hash: getOrCreateVisitorHash(),
          consent_required: Boolean(CONSENT_REQUIRED),
          consent_granted: Boolean(explicitConsent),
          gpc: isGpcActive() ? 1 : 0
        })
      });
    }).catch(function () {});
  }

  function checkAdGapSlots(gapEnabled) {
    if (!gapEnabled || WIDGET_MODE === 'chat_shield' || isOptedOut()) { return; }
    if (CONSENT_REQUIRED && !explicitConsent) { return; }
    var slots = document.querySelectorAll('[data-ad-gap-slot]');
    if (!slots || !slots.length) { return; }
    var vhash = getOrCreateVisitorHash();
    if (!vhash) { return; }

    window.setTimeout(function () {
      slots.forEach(function (slot) {
        if (slot.children.length > 0 || slot.textContent.trim().length > 0) { return; }
        fetch(API_ORIGIN + PATH_GAP_BID, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            site_key: SITE_KEY,
            visitor_hash: vhash,
            slot_id: slot.getAttribute('data-ad-gap-slot') || 'default',
            elapsed_ms: AUCTION_TIMEOUT_MS,
            consent_required: Boolean(CONSENT_REQUIRED),
            consent_granted: Boolean(explicitConsent),
            gpc: isGpcActive() ? 1 : 0
          })
        }).then(function (r) { return r.ok ? r.json() : null; }).then(function (bid) {
          if (!bid || !bid.fill || !isSafeHttpsDestination(bid.click_url)) { return; }
          var link = document.createElement('a');
          link.href = bid.click_url;
          link.rel = 'sponsored noopener noreferrer';
          link.target = '_blank';
          link.textContent = String(bid.headline || 'Sponsored').slice(0, 120);
          slot.appendChild(link);
        }).catch(function () {});
      });
    }, AUCTION_TIMEOUT_MS);
  }

  if (isGpcActive()) {
    purgeAllVisitorTokens();
  }

  fetch(API_ORIGIN + PATH_CONFIG + encodeURIComponent(SITE_KEY), { method: 'GET' })
    .then(function (r) { return r.ok ? r.json() : null; })
    .then(function (cfg) {
      if (!cfg) { return; }
      if (cfg.vapid_public_key) { registerPush(cfg.vapid_public_key); }
      checkAdGapSlots(cfg.gap_enabled !== false);
    })
    .catch(function () {});
})();
