=== KinetixBridge Web Push & Unsold Ad-Gap Recovery ===
Contributors: trispheronex
Tags: web-push, push-notifications, vapid, woocommerce, monetization
Requires at least: 6.0
Tested up to: 6.7
Requires PHP: 7.4
Stable tag: 1.3.4
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Open-auditable W3C VAPID Web Push & unsold ad-gap recovery with SHA-384 Subresource Integrity and a notification-only Service Worker.

== Description ==

KinetixBridge connects your WordPress or WooCommerce site to standard W3C VAPID Web Push and optional unsold ad-slot recovery without opaque script injectors or fetch-intercepting Service Workers.

* **W3C Subresource Integrity Pinned:** Enforces `sha384-oTWEn3FpyUg4SN4pCTupadqX0juTHpCO5dnO4O9V90pe+KrgPDnUA+cSpLdpswg4` on `sdk-v1.3.4.js`.
* **Notification-Only `/sw.js`:** Contains only `install`, `activate`, `push`, and HTTPS-validated `notificationclick` listeners (zero `fetch` handler, zero `importScripts`).
* **Privacy & Global Privacy Control (`Sec-GPC`):** Honors `navigator.globalPrivacyControl`, optional `sessionStorage` ephemeral mode, and EU ePrivacy CMP consent gating.

== External services ==

This plugin connects to the KinetixBridge first-party API (`https://kinetixbridge.com`) only after an administrator configures a Public Site Key in **Settings -> KinetixBridge Push**:

1. `GET https://kinetixbridge.com/sdk-v1.3.4.js` - Loads the W3C SHA-384 SRI-pinned client SDK.
2. `GET https://kinetixbridge.com/v1/public/config/{site_key}` - Retrieves public VAPID configuration for the configured site key.
3. `POST https://kinetixbridge.com/v1/public/subscribe` - Sends the browser-generated W3C PushSubscription endpoint, P-256 `p256dh`/`auth` keys, and IANA timezone only when a visitor explicitly grants browser notification permission.
4. `POST https://kinetixbridge.com/v1/public/gap-bid` - Requests a frequency-capped sponsor fallback creative when an unsold `[data-ad-gap-slot]` container remains empty (disabled automatically when `Sec-GPC` is active or Utility Mode is selected).
5. `POST https://kinetixbridge.com/v1/public/privacy-optout` - Records a visitor's CCPA/GPC Do-Not-Sell-or-Share preference.

* Service Provider: Trispheronex Engineering (https://kinetixbridge.com)
* Terms of Service: https://kinetixbridge.com/terms
* Privacy Policy: https://kinetixbridge.com/privacy
* GDPR Article 28 DPA: https://kinetixbridge.com/dpa
* Security & Live Checksum Verifier: https://kinetixbridge.com/security

== Changelog ==

= 1.3.4 =
* Enforced HTTPS and same-origin / verified click-route allowlist inside canonical `/sw.js` `notificationclick`.
* Removed non-CSPRNG fallback in favor of strict `crypto.getRandomValues` and added W3C `Sec-GPC` + EU ePrivacy consent gating.
* Added WordPress.org Plugin Check `External services` documentation and Article 28 DPA reference.
