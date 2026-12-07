'use strict';
function isEnumeratedClickRoute(pathname, search) {
  const prefix = '/v1/public/click/';
  if (!pathname.startsWith(prefix) || pathname.length <= prefix.length || pathname.length > 96 || search !== '') {
    return false;
  }
  for (let i = prefix.length; i < pathname.length; i++) {
    const c = pathname.charCodeAt(i);
    const ok = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 45 || c === 95;
    if (!ok) { return false; }
  }
  return true;
}

self.addEventListener('install', function () {
  self.skipWaiting();
});

self.addEventListener('activate', function (event) {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('push', function (event) {
  let payload = {};
  try {
    payload = event.data ? event.data.json() : {};
  } catch (_e) {
    payload = { title: 'Update', body: event.data ? event.data.text() : '' };
  }
  const title = String(payload.title || 'Notification').slice(0, 120);
  const options = {
    body: String(payload.body || '').slice(0, 240),
    icon: (typeof payload.icon === 'string' && payload.icon.startsWith('https://') && payload.icon.indexOf('\\') === -1) ? payload.icon : undefined,
    data: { click_path: typeof payload.click_path === 'string' ? payload.click_path : '/' }
  };
  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener('notificationclick', function (event) {
  event.notification.close();
  const rawPath = (event.notification.data && event.notification.data.click_path) ? String(event.notification.data.click_path).trim() : '/';
  let safeTarget = self.location.origin + '/';
  try {
    if (rawPath.indexOf('\\') === -1 && rawPath.indexOf('\0') === -1 && rawPath.indexOf('/..') === -1) {
      if (rawPath.startsWith('/') && !rawPath.startsWith('//')) {
        const candidate = new URL(rawPath, self.location.origin);
        if (candidate.protocol === 'https:' && candidate.origin === self.location.origin && candidate.username === '' && candidate.password === '' && candidate.pathname.indexOf('/..') === -1) {
          safeTarget = candidate.href;
        }
      } else {
        const parsed = new URL(rawPath);
        if (parsed.protocol === 'https:' && parsed.username === '' && parsed.password === '' && parsed.pathname.indexOf('/..') === -1) {
          if (parsed.origin === self.location.origin || (parsed.hostname === 'kinetixbridge.com' && isEnumeratedClickRoute(parsed.pathname, parsed.search))) {
            safeTarget = parsed.href;
          }
        }
      }
    }
  } catch (_err) {
    safeTarget = self.location.origin + '/';
  }
  event.waitUntil(self.clients.openWindow(safeTarget));
});
