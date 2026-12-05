=== KinetixBridge Web Push & Ad-Gap ===
Contributors: trispheronex
Tags: web push, push notifications, vapid, notifications, monetization
Requires at least: 5.8
Tested up to: 6.7
Requires PHP: 7.4
Stable tag: 1.3.3
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Open-auditable W3C VAPID Web Push notifications and unsold Ad-Gap recovery with SHA-384 Subresource Integrity and canonical /sw.js parity.

== Description ==
KinetixBridge connects your WordPress or WooCommerce site to the KinetixBridge W3C VAPID Web Push gateway (https://kinetixbridge.com/).

Security & Verifiability:
- Public Source Repository: https://github.com/Trispheronex/kinetixbridge-web-push
- Zero WordPress database reads of users, passwords, comments, or WooCommerce orders.
- Subresource Integrity (SHA-384) pinned frontend script (`sdk-v1.3.3.js`).
- Canonical `/sw.js` Service Worker (byte-for-byte identical to `https://kinetixbridge.com/sw.js`) with zero `fetch` event listeners and zero external script imports.
- Reproducible build manifest and open verification suite published at `https://kinetixbridge.com/release-manifest.json` and `https://kinetixbridge.com/verify.py`.
