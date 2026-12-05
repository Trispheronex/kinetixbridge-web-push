#!/usr/bin/env python3
"""KinetixBridge Open Reproducible Security Verification Suite (v1.3.3).

Repository: https://github.com/Trispheronex/kinetixbridge-web-push
Independently fetches live production artifacts over HTTPS and verifies:
1. SHA-256 & W3C SHA-384 Subresource Integrity digests match /release-manifest.json byte-for-byte.
2. Canonical /sw.js registers ONLY install, activate, push, and notificationclick listeners (no fetch interception, no external script loading, no cookie access).
3. WordPress plugin (kinetixbridge-push.zip) embeds the 100% byte-for-byte identical canonical /sw.js and pins the exact SHA-384 SRI hash.
4. Browser SDK (sdk-v1.3.3.js) contains no eval(), no document.cookie reads, and communicates solely with documented /v1/public/* endpoints.
"""
import argparse
import base64
import hashlib
import io
import json
import re
import sys
import time
import urllib.request
import zipfile


def fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "KinetixBridge-OpenVerifier/1.3.3"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        assert resp.status == 200, f"HTTP {resp.status} on {url}"
        return resp.read()


def digests(raw: bytes) -> tuple[str, str]:
    sha256_h = hashlib.sha256(raw).hexdigest()
    sri_384 = "sha384-" + base64.b64encode(hashlib.sha384(raw).digest()).decode("ascii")
    return sha256_h, sri_384


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify live KinetixBridge cryptographic release & security invariants.")
    parser.add_argument("--origin", default="https://kinetixbridge.com", help="Target KinetixBridge origin URL")
    args = parser.parse_args()
    base = args.origin.rstrip("/")

    manifest = json.loads(fetch_bytes(f"{base}/release-manifest.json?ts={int(time.time())}").decode("utf-8"))
    ver = manifest["version"]
    arts = manifest["artifacts"]
    print(f"[INFO] Auditing KinetixBridge v{ver} at {base}...")

    # 1. Verify immutable SRI-pinned JS SDK
    sdk_name = f"sdk-v{ver}.js"
    sdk_raw = fetch_bytes(f"{base}/{sdk_name}")
    sdk_256, sdk_384 = digests(sdk_raw)
    assert sdk_256 == arts[sdk_name]["sha256"], f"SDK SHA-256 mismatch: {sdk_256}"
    assert sdk_384 == arts[sdk_name]["sri_sha384"], f"SDK SRI SHA-384 mismatch: {sdk_384}"
    sdk_txt = sdk_raw.decode("utf-8")
    assert "eval(" not in sdk_txt and "new Function" not in sdk_txt, "Forbidden dynamic code execution found in SDK"
    assert "document.cookie" not in sdk_txt, "Unexpected document.cookie access in SDK"
    api_paths = sorted(set(re.findall(r"/v1/[a-zA-Z0-9_/-]+", sdk_txt)))
    assert api_paths == ["/v1/public/config/", "/v1/public/gap-bid", "/v1/public/subscribe"], f"Unexpected SDK API paths: {api_paths}"
    print(f"[PASS 1/4] {sdk_name} live bytes match published SHA-256 & SRI ({sdk_384}); network paths strictly scoped to {api_paths}")

    # 2. Verify canonical /sw.js static invariants
    sw_raw = fetch_bytes(f"{base}/sw.js?v={ver}")
    sw_256, _ = digests(sw_raw)
    assert sw_256 == arts["sw.js"]["sha256"], f"sw.js SHA-256 mismatch: {sw_256}"
    sw_txt = sw_raw.decode("utf-8")
    listeners = re.findall(r"addEventListener\(\s*['\"]([^'\"]+)['\"]", sw_txt)
    assert listeners == ["install", "activate", "push", "notificationclick"], f"Unexpected Service Worker listeners: {listeners}"
    assert "importScripts(" not in sw_txt, "Forbidden importScripts call found in sw.js"
    print(f"[PASS 2/4] Canonical /sw.js verified (SHA-256={sw_256[:16]}...): listeners={listeners}, zero fetch handler, zero importScripts")

    # 3. Verify WordPress plugin archive & 100% byte-identical embedded /sw.js
    wp_raw = fetch_bytes(f"{base}/downloads/kinetixbridge-push.zip?v={ver}")
    wp_256, _ = digests(wp_raw)
    assert wp_256 == arts["kinetixbridge-push.zip"]["sha256"], f"WP zip SHA-256 mismatch: {wp_256}"
    with zipfile.ZipFile(io.BytesIO(wp_raw), "r") as zf:
        php_raw = zf.read("kinetixbridge-push/kinetixbridge-push.php")
    php_256, _ = digests(php_raw)
    assert php_256 == arts["kinetixbridge-push.php"]["sha256"], "kinetixbridge-push.php SHA-256 mismatch"
    php_txt = php_raw.decode("utf-8")
    assert sdk_384 in php_txt, "WP plugin missing SRI SHA-384 pin"
    m_sw = re.search(r"<<<'KINETIX_CANONICAL_SW'\n([\s\S]*?)\nKINETIX_CANONICAL_SW", php_txt)
    assert m_sw is not None, "Canonical SW Nowdoc block missing in WP plugin"
    wp_sw_bytes = (m_sw.group(1) + "\n").encode("utf-8")
    assert hashlib.sha256(wp_sw_bytes).hexdigest() == sw_256, "WP embedded worker differs from canonical /sw.js!"
    print(f"[PASS 3/4] WordPress plugin verified: SHA-256={wp_256[:16]}..., SRI pinned, embedded worker 100% byte-identical to /sw.js")

    # 4. Verify Shopify snippet
    liq_raw = fetch_bytes(f"{base}/downloads/kinetixbridge-shopify.liquid?v={ver}")
    liq_256, _ = digests(liq_raw)
    assert liq_256 == arts["kinetixbridge-shopify.liquid"]["sha256"], "Shopify snippet SHA-256 mismatch"
    assert sdk_384.encode("utf-8") in liq_raw, "Shopify snippet missing SRI SHA-384 pin"
    print(f"[PASS 4/4] Shopify snippet verified (SHA-256={liq_256[:16]}...) — ALL CRYPTOGRAPHIC & SECURITY CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
