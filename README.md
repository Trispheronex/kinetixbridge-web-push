# KinetixBridge — Open-Auditable W3C VAPID Web Push & Unsold Ad-Gap SDK (v1.3.5)

[![Verify Live KinetixBridge SRI & Canonical Worker](https://github.com/Trispheronex/kinetixbridge-web-push/actions/workflows/verify-live-release.yml/badge.svg)](https://github.com/Trispheronex/kinetixbridge-web-push/actions/workflows/verify-live-release.yml)

Official open-source client SDK, canonical notification-only Service Worker (`/sw.js`), GPLv2 WordPress/WooCommerce plugin, and Shopify App Proxy connector for [KinetixBridge](https://kinetixbridge.com).

## One-Command Uncached Bare-URL & GitHub Tag Parity Verification

Verify live Cloudflare edge bare URLs, HTTP `Cache-Control: no-store` headers, V8/AST call-site security, `POST` `Sec-GPC` opt-out persistence, 7-vector hostile redirect blocking, and raw byte equality against immutable tag `v1.3.5`:

```bash
curl -fsSL https://kinetixbridge.com/verify.sh | sh
```

## Verified v1.3.5 Cryptographic Digests (Tag `v1.3.5`)

* `sdk/sdk-v1.3.5.js` — SHA-256: `28f45fc7e4e66a349a8644552e8d7ce1f379be5ae1375cb29c9fdfe113b2a245` | W3C SRI: `sha384-vHCgI2dSrj0XAH6cBfsubOwvmSXatqSBpjwmFy9rA0ebR5P5idiY7IJARD1A+JlU`
* `sdk/sw.js` & `shopify/sw.js` (`/apps/push-sw/sw.js`) — SHA-256: `27735363296d0d91dd31458686c0f5acc49ba498b871e209144aa6696b8f30e9` (notification-only: `install`, `activate`, `push`, backslash/userinfo-hardened HTTPS `notificationclick` — zero `fetch` handler, zero `importScripts`)
* `wordpress-plugin/kinetixbridge-push.php` — SHA-256: `95753bc88cabb01b8dc894360e5a21539439e04516f7414ff00f3020a20284b3`
* `wordpress-plugin/kinetixbridge-push.zip` — SHA-256: `77757909d1777d486931549c7f139664c38a9ba977b9bc64ccfb4b69cfc382d5`
* `shopify/kinetixbridge-push.liquid` — SHA-256: `86147c040fa468c342e5211b2df05a9a4b54261a1f03b7032b005d44c88ee020`

## Documentation & Binding Legal Framework

* Live WebCrypto Verifier & Call-Site AST Audit: https://kinetixbridge.com/security
* Developer Setup Guide: https://kinetixbridge.com/docs
* GDPR / CCPA / Sec-GPC Policy & Sub-Processor Register (`v2026.12-R2`): https://kinetixbridge.com/privacy
* GDPR Article 28(3)(a)–(h) Data Processing Addendum: https://kinetixbridge.com/dpa
* Terms of Service & 70% Net Revenue-Share Schedule: https://kinetixbridge.com/terms
