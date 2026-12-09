# KinetixBridge — Open-Auditable W3C VAPID Web Push & Unsold Ad-Gap SDK (v1.3.6)

[![Verify Live KinetixBridge SRI & Canonical Worker](https://github.com/Trispheronex/kinetixbridge-web-push/actions/workflows/verify-live-release.yml/badge.svg)](https://github.com/Trispheronex/kinetixbridge-web-push/actions/workflows/verify-live-release.yml)

Official open-source client SDK, canonical notification-only Service Worker (`/sw.js`), GPLv2 WordPress/WooCommerce plugin, and Shopify App Proxy connector for [KinetixBridge](https://kinetixbridge.com).

## One-Command Uncached Bare-URL, Acorn ESTree AST & GitHub Tag Parity Verification

Verify live Cloudflare edge bare URLs, HTTP `Cache-Control: no-store` headers, ECMAScript 2022 ESTree AST (`acorn`) call-site security, `POST` `Sec-GPC` + CMP server enforcement, 8-vector hostile redirect blocking, and raw byte equality against immutable tag `v1.3.6`:

```bash
curl -fsSL https://kinetixbridge.com/verify.sh | sh
```

## Verified v1.3.6 Cryptographic Digests (Tag `v1.3.6`)

* `sdk/sdk-v1.3.6.js` — SHA-256: `eef644807ed891bef545a32775b186e7d6e8c4877029b3b6c4dcbde635a8db0a` | W3C SRI: `sha384-+WPbItuaIxteyJnOfWDqPjQr+gLnCXCwfYw2tpQw4NTyyA7/MMhKP9tu66uPBMaq`
* `sdk/sw.js` & `shopify/sw.js` (`/apps/push-sw/sw.js`) — SHA-256: `8415854231fd105d4f3c140b206ef60018a799e87a17df9e3096497ac2bfdff6` (notification-only: `install`, `activate`, `push`, enumerated HTTPS `notificationclick` — zero `fetch` handler, zero `importScripts`)
* `wordpress-plugin/kinetixbridge-push.php` — SHA-256: `3643d6e12f9256e382ca3e841d76501b3fec5d258f92ee1a7eea16c58155f2e8`
* `wordpress-plugin/kinetixbridge-push.zip` — SHA-256: `f2cf6f580a0cab042f86d0e3e225ca7c7825d60250e9cc20dabcb446ebcdbb54`
* `shopify/kinetixbridge-push.liquid` — SHA-256: `618efa71e09eda6c63235cd3a164833c9fbee2e1df91d2e1f262c85cf3d458b9`

## Documentation, Live Attestation & Binding Legal Framework

* Live Machine-Readable Security & Header Attestation: https://kinetixbridge.com/audit-attestation.json
* Live WebCrypto Verifier & Acorn ESTree AST Audit: https://kinetixbridge.com/security
* Developer Setup Guide: https://kinetixbridge.com/docs
* GDPR / CCPA / Sec-GPC Policy & Sub-Processor Register (`v2026.12-R3`): https://kinetixbridge.com/privacy
* GDPR Article 28(3)(a)–(h) Data Processing Addendum: https://kinetixbridge.com/dpa
* Terms of Service & 70% Net Revenue-Share Schedule: https://kinetixbridge.com/terms
