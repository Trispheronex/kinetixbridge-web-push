=== KinetixBridge Web Push & Unsold Ad-Gap Recovery ===
Contributors: trispheronex
Tags: web-push, push-notifications, vapid, notifications, monetization
Requires at least: 6.4
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.3.6
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Open-auditable W3C VAPID Web Push & unsold ad-gap recovery with SHA-384 Subresource Integrity and a notification-only Service Worker.

== Description ==

KinetixBridge connects your WordPress site to standard W3C VAPID Web Push and optional unsold ad-slot recovery without opaque remote script injectors or fetch-intercepting Service Workers.

* **Bundled Local SDK with W3C Subresource Integrity:** Enqueues local `assets/js/sdk-v1.3.6.js` via `wp_enqueue_script()` pinned to `sha384-+WPbItuaIxteyJnOfWDqPjQr+gLnCXCwfYw2tpQw4NTyyA7/MMhKP9tu66uPBMaq`.
* **Notification-Only Service Worker (`/?kinetixbridge_sw=1`):** Contains only `install`, `activate`, `push`, and enumerated HTTPS-validated `notificationclick` listeners (zero `fetch` handler, zero `importScripts`, Acorn ESTree AST verified).
* **Privacy & Global Privacy Control (`Sec-GPC`):** Honors `navigator.globalPrivacyControl`, durable server-side opt-out sync, optional `sessionStorage` ephemeral mode, and EU ePrivacy CMP consent gating with full withdrawal cleanup.

== External services ==

All JavaScript assets (`assets/js/sdk-v1.3.6.js` and `sw.js`) are bundled and served locally from your WordPress installation. This plugin makes runtime JSON API requests to the KinetixBridge first-party service (`https://kinetixbridge.com`) only after an administrator configures a Public Site Key in **Settings -> KinetixBridge Push**:

1. `GET https://kinetixbridge.com/v1/public/config/{site_key}` - Retrieves public VAPID configuration and mode flags for the configured site key.
2. `POST https://kinetixbridge.com/v1/public/subscribe` - Sends the browser-generated W3C PushSubscription endpoint, P-256 `p256dh`/`auth` public keys, and IANA timezone only when a visitor explicitly grants browser notification permission.
3. `POST https://kinetixbridge.com/v1/public/gap-bid` - Requests a frequency-capped sponsor fallback creative when an unsold `[data-ad-gap-slot]` container remains empty (suppressed automatically when `Sec-GPC` or opt-out is active).
4. `POST https://kinetixbridge.com/v1/public/privacy-optout` - Records a visitor's CCPA/GPC Do-Not-Sell-or-Share or CMP withdrawal preference.
5. `GET https://kinetixbridge.com/v1/public/click/{campaign_id}` - Processes HTTPS-only campaign click accounting when a visitor clicks a notification or sponsored fallback link.

* Service Provider: Trispheronex Engineering (https://kinetixbridge.com | info@kinetixbridge.com)
* Terms of Service & 70% Revenue-Share Schedule: https://kinetixbridge.com/terms
* Privacy Policy (GDPR/CCPA & Sub-Processor Register): https://kinetixbridge.com/privacy
* GDPR Article 28(3) Data Processing Addendum: https://kinetixbridge.com/dpa
* Security & Reproducible Build Verifier: https://kinetixbridge.com/security

== Installation ==

1. Upload the `kinetixbridge-push` folder to `/wp-content/plugins/` or install the plugin through the WordPress **Plugins -> Add New** screen.
2. Activate **KinetixBridge Web Push & Unsold Ad-Gap Recovery**.
3. Generate a free Public Site Key at `https://kinetixbridge.com` and paste it under **Settings -> KinetixBridge Push**.

== Frequently Asked Questions ==

= Does this plugin load external JavaScript or track visitors on activation? =
No. Both `sdk-v1.3.6.js` and `sw.js` are bundled locally inside the plugin, and the plugin remains completely dormant until an administrator saves a Public Site Key.

= Does the Service Worker intercept page fetches? =
No. The canonical worker registers only `install`, `activate`, `push`, and `notificationclick` listeners with zero `fetch` event handler.

== Changelog ==

= 1.3.6 =
* Bundled local `assets/js/sdk-v1.3.6.js` via `wp_enqueue_script()` with W3C SHA-384 Subresource Integrity and `uninstall.php` option cleanup.
* Added standards-compliant Acorn ESTree AST verification, `query_vars` Service Worker routing, and server-side CMP consent gating.
