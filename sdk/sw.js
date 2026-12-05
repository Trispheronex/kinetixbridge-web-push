'use strict';
// KinetixBridge Canonical Notification-Only Service Worker (v1.3.3)
// AUDIT INVARIANTS: Notification-only worker — zero network interception, zero external script loading, zero cookie access.
const EDGE_ORIGIN = "https://kinetixbridge.com";

self.addEventListener('install', function () {
  self.skipWaiting();
});

self.addEventListener('activate', function (event) {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('push', function (event) {
  let payload = { title: 'Update', body: '', icon: null, image: null, data: {} };
  if (event.data) {
    try {
      payload = Object.assign(payload, event.data.json());
    } catch (err) {
      payload.body = event.data.text();
    }
  }
  const opts = {
    body: payload.body || '',
    data: payload.data || {},
    renotify: false
  };
  if (payload.icon) opts.icon = payload.icon;
  if (payload.image) opts.image = payload.image;
  event.waitUntil(self.registration.showNotification(payload.title || 'Notification', opts));
});

self.addEventListener('notificationclick', function (event) {
  event.notification.close();
  const data = event.notification.data || {};
  const rawPath = data.click_path || '/';
  let targetUrl = EDGE_ORIGIN;
  try {
    targetUrl = rawPath.startsWith('http://') || rawPath.startsWith('https://')
      ? rawPath
      : new URL(rawPath, EDGE_ORIGIN).href;
  } catch (err) {
    targetUrl = EDGE_ORIGIN;
  }
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(function (winClients) {
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl);
      }
      if (winClients.length > 0 && 'focus' in winClients[0]) {
        winClients[0].navigate(targetUrl);
        return winClients[0].focus();
      }
    })
  );
});
