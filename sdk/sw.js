'use strict';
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
    if (rawPath.indexOf('\\') === -1 && rawPath.indexOf('\0') === -1) {
      if (rawPath.startsWith('/') && !rawPath.startsWith('//')) {
        const candidate = new URL(rawPath, self.location.origin);
        if (candidate.protocol === 'https:' && candidate.origin === self.location.origin && candidate.username === '' && candidate.password === '') {
          safeTarget = candidate.href;
        }
      } else {
        const parsed = new URL(rawPath);
        if (parsed.protocol === 'https:' && parsed.username === '' && parsed.password === '' && (parsed.origin === self.location.origin || (parsed.hostname === 'kinetixbridge.com' && parsed.pathname.startsWith('/v1/public/click/')))) {
          safeTarget = parsed.href;
        }
      }
    }
  } catch (_err) {
    safeTarget = self.location.origin + '/';
  }
  event.waitUntil(self.clients.openWindow(safeTarget));
});
