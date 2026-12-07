# KinetixBridge — Open-Auditable W3C VAPID Web Push & Unsold Ad-Gap SDK (v1.3.4)

[![Verify Live KinetixBridge SRI & Canonical Worker](https://github.com/Trispheronex/kinetixbridge-web-push/actions/workflows/verify-live-release.yml/badge.svg)](https://github.com/Trispheronex/kinetixbridge-web-push/actions/workflows/verify-live-release.yml)

Official open-source client SDK, canonical notification-only Service Worker (`/sw.js`), GPLv2 WordPress/WooCommerce plugin, and Shopify App Proxy connector for [KinetixBridge](https://kinetixbridge.com).

## One-Command Live Production & GitHub Raw Byte Parity Verification

Verify that live Cloudflare edge bytes match this repository's immutable `v1.3.4` tag SHA-256 digests, W3C SHA-384 Subresource Integrity pins, lexical JS token rules, and `Sec-GPC: 1` runtime enforcement:

```bash
curl -fsSL https://kinetixbridge.com/verify.sh | sh
```

## Verified v1.3.4 Cryptographic Digests

* `sdk/sdk-v1.3.4.js` — SHA-256: `2af6d9053887bab8a75c0846e78bf6ae67111393b771acad3620cad9589a6135` | W3C SRI: `sha384-oTWEn3FpyUg4SN4pCTupadqX0juTHpCO5dnO4O9V90pe+KrgPDnUA+cSpLdpswg4`
* `sdk/sw.js` & `shopify/sw.js` (`/apps/push-sw/sw.js`) — SHA-256: `a5d3c1ecdf714b82715d73f9997461b79f6dd2f4fe496111a17a9f13a069feb0` (notification-only: `install`, `activate`, `push`, HTTPS-validated `notificationclick` — zero `fetch` handler, zero `importScripts`)
* `wordpress-plugin/kinetixbridge-push.php` — SHA-256: `395678751f4e4779cbc724ebbabf52c8756b59c693ff0eb1e62f189542f4d8fb`
* `wordpress-plugin/kinetixbridge-push.zip` — SHA-256: `85223c13368e03d9a8b6d480dce54312d37c658ba8cad6cc5d7cdfd497b3d176`
* `shopify/kinetixbridge-push.liquid` — SHA-256: `90c9e35b762d943eba31624b2c06010e37597628c968e519fb04844800471b73`

## Documentation & Legal Framework

* Live WebCrypto Verifier & Network Data-Flow Diagram: https://kinetixbridge.com/security
* Developer Setup Guide: https://kinetixbridge.com/docs
* GDPR / CCPA / Sec-GPC Compliance & Backup Retention Policy: https://kinetixbridge.com/privacy
* GDPR Article 28 Data Processing Addendum: https://kinetixbridge.com/dpa
* Terms of Service & 70% Co-Op Revenue-Share SLA: https://kinetixbridge.com/terms
