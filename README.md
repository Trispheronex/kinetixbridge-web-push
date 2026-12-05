# KinetixBridge — Open-Auditable W3C VAPID Web Push & Unsold Ad-Gap SDK (v1.3.3)

[![Verify Live KinetixBridge SRI & Canonical Worker](https://github.com/Trispheronex/kinetixbridge-web-push/actions/workflows/verify-live-release.yml/badge.svg)](https://github.com/Trispheronex/kinetixbridge-web-push/actions/workflows/verify-live-release.yml)

Official open-source client SDK, canonical notification-only Service Worker (`/sw.js`), GPLv2 WordPress/WooCommerce plugin, and Shopify snippet for [KinetixBridge](https://kinetixbridge.com/).

## One-Command Live Production Verification
Verify that live Cloudflare edge bytes match this repository's published SHA-256 and W3C SHA-384 Subresource Integrity digests:

    curl -fsSL https://kinetixbridge.com/verify.sh | sh

## Verified v1.3.3 Cryptographic Digests
- `sdk/sdk-v1.3.3.js` W3C SRI: `sha384-E/y5R2j6zGnYpvqoFv15WvTZsyToJcNGv/XoS7YZrL854bFLkDz4LR0AKpAyMG1S`
- `sdk/sw.js` SHA-256: `e14274dbabdd18aa31735621f45e99b613cd845400320f5175cf799e9a730591` (notification-only: `install`, `activate`, `push`, `notificationclick` — zero `fetch` handler, zero external script imports)
- `wordpress-plugin/kinetixbridge-push.zip` SHA-256: `e72a7a8ca786a56c08a9351f437f2f7b64781f7d65828b0013c8a4d585bd0e83`

## Documentation & Legal Framework
- Live WebCrypto Verifier & Network Data-Flow Diagram: https://kinetixbridge.com/security
- Developer Setup Guide: https://kinetixbridge.com/docs
- GDPR / CCPA / ePrivacy Compliance & Retention Policy: https://kinetixbridge.com/privacy
- Terms of Service & Co-Op Brand-Safety SLA: https://kinetixbridge.com/terms
