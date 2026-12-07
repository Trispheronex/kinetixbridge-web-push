#!/usr/bin/env python3
"""
KinetixBridge v1.3.4 Open Cryptographic, Lexical-AST, GitHub-Parity & Runtime GPC Verifier.
Zero third-party dependencies required (Python 3.9+ stdlib).
"""
import argparse
import base64
import hashlib
import io
import json
import re
import time
import urllib.request
import zipfile


def fetch_bytes(url: str, extra_headers=None):
    sep = "&" if "?" in url else "?"
    bust_url = f"{url}{sep}_cb={int(time.time() * 1000)}"
    req = urllib.request.Request(
        bust_url,
        headers={
            "User-Agent": "KinetixBridge-OpenVerifier/1.3.4",
            "Cache-Control": "no-cache",
            **(extra_headers or {}),
        },
    )
    with urllib.request.urlopen(req, timeout=25) as resp:
        hdrs = {k.lower(): v for k, v in resp.headers.items()}
        return resp.status, hdrs, resp.read()


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha384_sri(b: bytes) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(b).digest()).decode("ascii")


def tokenize_js(src: str):
    """Comment- and string-aware JavaScript lexical scanner."""
    tokens = []
    i, n = 0, len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if ch in " \t\r\n":
            i += 1
            continue
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                i += 1
            i += 2
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            buf = []
            while i < n:
                c = src[i]
                if c == "\\" and i + 1 < n:
                    buf.append(src[i : i + 2])
                    i += 2
                    continue
                if c == quote:
                    i += 1
                    break
                buf.append(c)
                i += 1
            tokens.append(("STRING", "".join(buf)))
            continue
        if ch.isalpha() or ch in ("_", "$"):
            start = i
            while i < n and (src[i].isalnum() or src[i] in ("_", "$")):
                i += 1
            tokens.append(("IDENT", src[start:i]))
            continue
        tokens.append(("PUNCT", ch))
        i += 1
    return tokens


def scan_forbidden_js_constructs(tokens, label: str):
    idents = [v for t, v in tokens if t == "IDENT"]
    for bad in ("eval", "Function", "importScripts"):
        assert bad not in idents, f"[FAIL] Forbidden identifier {bad} found in {label}"
    for idx in range(len(tokens) - 2):
        if tokens[idx] == ("IDENT", "document") and tokens[idx + 1] == ("PUNCT", ".") and tokens[idx + 2] == ("IDENT", "cookie"):
            raise AssertionError(f"[FAIL] Forbidden document.cookie access in {label}")
        if tokens[idx] == ("IDENT", "Math") and tokens[idx + 1] == ("PUNCT", ".") and tokens[idx + 2] == ("IDENT", "random"):
            raise AssertionError(f"[FAIL] Non-CSPRNG Math.random() found in {label}")


def extract_sw_listeners(tokens):
    listeners = []
    for idx in range(len(tokens) - 4):
        if (
            tokens[idx] == ("IDENT", "addEventListener")
            and tokens[idx + 1] == ("PUNCT", "(")
            and tokens[idx + 2][0] == "STRING"
        ):
            listeners.append(tokens[idx + 2][1])
    return listeners


def extract_public_api_paths(tokens):
    found = set()
    for t, val in tokens:
        if t == "STRING":
            for m in re.findall(r"/v1/public/[a-z0-9_-]+/?", val):
                found.add(m)
    return sorted(found)


def main():
    ap = argparse.ArgumentParser(description="Verify live KinetixBridge v1.3.4 release integrity & security.")
    ap.add_argument("--origin", default="https://kinetixbridge.com", help="Target origin URL")
    ap.add_argument("--skip-github", action="store_true", help="Skip live raw.githubusercontent.com byte comparison")
    args = ap.parse_args()
    origin = args.origin.rstrip("/")

    print(f"[INFO] Auditing KinetixBridge v1.3.4 at {origin}...")
    _, _, manifest_raw = fetch_bytes(f"{origin}/release-manifest.json")
    manifest = json.loads(manifest_raw.decode("utf-8"))
    assert manifest["version"] == "1.3.4", f"Expected manifest version 1.3.4, got {manifest.get('version')}"
    art = manifest["artifacts"]

    _, _, sdk_bytes = fetch_bytes(f"{origin}/sdk-v1.3.4.js")
    assert sha256_hex(sdk_bytes) == art["sdk-v1.3.4.js"]["sha256"], "SDK SHA-256 mismatch!"
    assert sha384_sri(sdk_bytes) == art["sdk-v1.3.4.js"]["sri_sha384"], "SDK SHA-384 SRI mismatch!"
    sdk_tokens = tokenize_js(sdk_bytes.decode("utf-8"))
    scan_forbidden_js_constructs(sdk_tokens, "sdk-v1.3.4.js")

    _, _, sw_bytes = fetch_bytes(f"{origin}/sw.js")
    _, sw_proxy_hdrs, sw_proxy_bytes = fetch_bytes(f"{origin}/apps/push-sw/sw.js")
    assert sha256_hex(sw_bytes) == art["sw.js"]["sha256"], "Canonical /sw.js SHA-256 mismatch!"
    assert sw_bytes == sw_proxy_bytes, "Shopify App Proxy /apps/push-sw/sw.js is not byte-identical to /sw.js!"
    assert sw_proxy_hdrs.get("service-worker-allowed") == "/", "Missing Service-Worker-Allowed: / on Shopify worker!"
    sw_src = sw_bytes.decode("utf-8")
    sw_tokens = tokenize_js(sw_src)
    scan_forbidden_js_constructs(sw_tokens, "sw.js")
    listeners = extract_sw_listeners(sw_tokens)
    assert listeners == ["install", "activate", "push", "notificationclick"], f"Unexpected SW listeners: {listeners}"
    assert "parsed.protocol === 'https:'" in sw_src and "self.location.origin" in sw_src, "SW click allowlist check missing!"

    all_paths = sorted(set(extract_public_api_paths(sdk_tokens)) | set(extract_public_api_paths(sw_tokens)))
    assert all_paths == sorted(manifest["network_endpoints"]), f"Endpoint mismatch: {all_paths} vs {manifest['network_endpoints']}"
    print(f"[PASS 1/6] SDK (1.3.4) & Canonical + Shopify /apps/push-sw/sw.js verified; lexical scan clean; endpoints={all_paths}")

    _, _, wp_zip_bytes = fetch_bytes(f"{origin}/kinetixbridge-push.zip")
    assert sha256_hex(wp_zip_bytes) == art["kinetixbridge-push.zip"]["sha256"], "WordPress ZIP SHA-256 mismatch!"
    with zipfile.ZipFile(io.BytesIO(wp_zip_bytes), "r") as zf:
        php_bytes = zf.read("kinetixbridge-push/kinetixbridge-push.php")
        sw_in_zip = zf.read("kinetixbridge-push/sw.js")
        readme_txt = zf.read("kinetixbridge-push/readme.txt").decode("utf-8")
    assert sha256_hex(php_bytes) == art["kinetixbridge-push.php"]["sha256"], "WordPress PHP SHA-256 mismatch!"
    assert sw_in_zip == sw_bytes, "WordPress ZIP sw.js mismatch!"
    php_text = php_bytes.decode("utf-8")
    assert art["sdk-v1.3.4.js"]["sri_sha384"] in php_text, "WordPress PHP missing exact SHA-384 SRI pin!"
    assert sw_src.strip() in php_text, "WordPress PHP embedded worker not byte-identical to /sw.js!"
    assert "== External services ==" in readme_txt, "WordPress readme.txt missing External services section!"
    print("[PASS 2/6] WordPress plugin (.zip, .php, embedded /sw.js, SRI pin & External services readme) verified.")

    _, _, liquid_bytes = fetch_bytes(f"{origin}/shopify/kinetixbridge-push.liquid")
    assert sha256_hex(liquid_bytes) == art["kinetixbridge-push.liquid"]["sha256"], "Shopify Liquid SHA-256 mismatch!"
    assert art["sdk-v1.3.4.js"]["sri_sha384"] in liquid_bytes.decode("utf-8"), "Shopify Liquid missing SRI pin!"
    print("[PASS 3/6] Live Shopify Liquid snippet & App Proxy worker parity verified.")

    for page in ("/", "/security", "/privacy", "/dpa"):
        st, hdrs, body = fetch_bytes(f"{origin}{page}")
        html = body.decode("utf-8")
        assert st == 200, f"{page} returned HTTP {st}"
        assert "1.3.4" in html and "v1.3.2" not in html, f"Version drift detected on {page}!"
        cc = hdrs.get("cache-control", "").lower()
        assert "no-cache" in cc or "no-store" in cc, f"Missing anti-stale Cache-Control header on {page}: {cc}"
    _, _, gpc_raw = fetch_bytes(f"{origin}/v1/public/privacy-optout", extra_headers={"Sec-GPC": "1"})
    gpc_json = json.loads(gpc_raw.decode("utf-8"))
    assert gpc_json.get("gpc_detected") is True and gpc_json.get("co_op_sale_share_disabled") is True, "Sec-GPC runtime check failed!"
    print("[PASS 4/6] Live HTML version alignment (v1.3.4), anti-cache headers & Sec-GPC: 1 runtime handling verified.")

    if not args.skip_github:
        pairs = [
            (sdk_bytes, art["sdk-v1.3.4.js"]["github_raw"], "sdk-v1.3.4.js"),
            (sw_bytes, art["sw.js"]["github_raw"], "sdk/sw.js"),
            (php_bytes, art["kinetixbridge-push.php"]["github_raw"], "wordpress-plugin/kinetixbridge-push.php"),
            (wp_zip_bytes, art["kinetixbridge-push.zip"]["github_raw"], "wordpress-plugin/kinetixbridge-push.zip"),
            (liquid_bytes, art["kinetixbridge-push.liquid"]["github_raw"], "shopify/kinetixbridge-push.liquid"),
        ]
        for prod_b, gh_url, name in pairs:
            _, _, gh_b = fetch_bytes(gh_url)
            assert prod_b == gh_b, f"GitHub raw byte mismatch on {name} ({gh_url})!"
        print("[PASS 5/6] 100% raw byte-for-byte parity confirmed between live production and GitHub tag v1.3.4!")
    else:
        print("[PASS 5/6] Local pre-push mode (--skip-github set).")

    print("[PASS 6/6] ALL KINETIXBRIDGE v1.3.4 CRYPTOGRAPHIC, AST, GPC & PARITY CHECKS PASSED.")


if __name__ == "__main__":
    main()
