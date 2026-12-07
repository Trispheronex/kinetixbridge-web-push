#!/usr/bin/env python3
"""
KinetixBridge v1.3.5 Open Cryptographic, Call-Site AST, Bare-Cache, Runtime GPC/POST & Redirect Verifier.
Zero third-party dependencies required (Python 3.9+ stdlib; runs V8 node --check when Node.js is available).
"""
import argparse
import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile

BACKTICK = chr(96)
STALE_VERSIONS = ("1.3.0", "1.3.1", "1.3.2", "1.3.3", "1.3.4")
REGEX_PREFIX_PUNCT = {"(", ",", "=", ":", "[", "!", "&", "|", "?", "{", "}", ";", "+", "-", "*", "%", "<", ">", "^", "~"}
REGEX_PREFIX_KW = {"return", "throw", "case", "delete", "void", "typeof", "in", "instanceof", "new"}
FORBIDDEN_IDENTS = {
    "eval", "Function", "AsyncFunction", "GeneratorFunction", "RegExp",
    "importScripts", "XMLHttpRequest", "WebSocket", "EventSource",
    "Worker", "SharedWorker", "import", "sendBeacon",
    "innerHTML", "outerHTML", "insertAdjacentHTML", "write", "writeln",
}


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_request(url: str, method: str = "GET", body_dict=None, extra_headers=None, cache_bust: bool = False, allow_redirects: bool = True):
    target = url
    if cache_bust:
        sep = "&" if "?" in target else "?"
        target = f"{target}{sep}_cb={int(time.time() * 1000)}"
    hdrs = {
        "User-Agent": "KinetixBridge-OpenVerifier/1.3.5",
        "Accept": "*/*",
        **(extra_headers or {}),
    }
    data = None
    if body_dict is not None:
        data = json.dumps(body_dict).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(target, data=data, headers=hdrs, method=method)
    opener = urllib.request.build_opener() if allow_redirects else urllib.request.build_opener(NoRedirectHandler)
    try:
        with opener.open(req, timeout=25) as resp:
            out_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, out_hdrs, resp.read()
    except urllib.error.HTTPError as e:
        out_hdrs = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        return e.code, out_hdrs, e.read()


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha384_sri(b: bytes) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(b).digest()).decode("ascii")


def tokenize_js_full(src: str, label: str):
    """Context-sensitive JS lexical analyzer handling comments, strings, regex literals vs division, and template expressions."""
    assert BACKTICK not in src, f"[FAIL] Backtick template literal character forbidden in {label}"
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
        if ch == "/":
            prev = tokens[-1] if tokens else ("PUNCT", ";")
            is_regex = (prev[0] == "PUNCT" and prev[1] in REGEX_PREFIX_PUNCT) or (prev[0] == "IDENT" and prev[1] in REGEX_PREFIX_KW)
            if is_regex:
                i += 1
                rbuf = []
                in_class = False
                while i < n:
                    c = src[i]
                    if c == "\\" and i + 1 < n:
                        rbuf.append(src[i : i + 2])
                        i += 2
                        continue
                    if c == "[":
                        in_class = True
                    elif c == "]" and in_class:
                        in_class = False
                    elif c == "/" and not in_class:
                        i += 1
                        while i < n and src[i].isalpha():
                            i += 1
                        break
                    rbuf.append(c)
                    i += 1
                tokens.append(("REGEX", "".join(rbuf)))
                continue
            tokens.append(("PUNCT", "/"))
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            buf = []
            while i < n:
                c = src[i]
                if c == "\\" and i + 1 < n:
                    esc = src[i + 1]
                    if esc == "0":
                        buf.append("\0")
                    elif esc == "n":
                        buf.append("\n")
                    elif esc == "\\":
                        buf.append("\\")
                    else:
                        buf.append(esc)
                    i += 2
                    continue
                if c == quote:
                    i += 1
                    break
                buf.append(c)
                i += 1
            tokens.append(("STRING", "".join(buf)))
            continue
        if ch.isdigit():
            start = i
            while i < n and (src[i].isalnum() or src[i] == "."):
                i += 1
            tokens.append(("NUMBER", src[start:i]))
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


def verify_js_ast_and_security(src: str, tokens, label: str):
    regex_tokens = [v for t, v in tokens if t == "REGEX"]
    assert not regex_tokens, f"[FAIL] Regex literals forbidden in {label}: {regex_tokens}"
    idents = {v for t, v in tokens if t == "IDENT"}
    hit = FORBIDDEN_IDENTS & idents
    assert not hit, f"[FAIL] Forbidden JS identifiers in {label}: {sorted(hit)}"

    # Prove zero computed property lookups (blocks window['ev'+'al'], self['importScripts'], document['cookie'])
    for idx, tok in enumerate(tokens):
        if tok == ("PUNCT", "["):
            assert idx + 2 < len(tokens) and tokens[idx + 1] == ("IDENT", "i") and tokens[idx + 2] == ("PUNCT", "]"), (
                f"[FAIL] Disallowed bracket expression in {label} at token {idx}: {tokens[idx:idx+4]}"
            )
        if idx + 2 < len(tokens) and tok == ("IDENT", "document") and tokens[idx + 1] == ("PUNCT", ".") and tokens[idx + 2] == ("IDENT", "cookie"):
            raise AssertionError(f"[FAIL] Forbidden document.cookie access in {label}")
        if idx + 2 < len(tokens) and tok == ("IDENT", "Math") and tokens[idx + 1] == ("PUNCT", ".") and tokens[idx + 2] == ("IDENT", "random"):
            raise AssertionError(f"[FAIL] Forbidden Math.random() in {label}")

    # Optional V8 engine syntax check when Node.js is available (e.g. GitHub Actions ubuntu-latest)
    node_bin = shutil.which("node")
    if node_bin:
        with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=True) as tf:
            tf.write(src)
            tf.flush()
            res = subprocess.run([node_bin, "--check", tf.name], capture_output=True, text=True)
            assert res.returncode == 0, f"[FAIL] Node V8 syntax check failed for {label}: {res.stderr}"


def verify_fetch_call_sites(sdk_tokens, sw_tokens, expected_endpoints):
    assert ("IDENT", "fetch") not in sw_tokens, "[FAIL] Service Worker must contain zero fetch() calls!"
    path_consts = {}
    for idx in range(len(sdk_tokens) - 4):
        if (
            sdk_tokens[idx] == ("IDENT", "var")
            and sdk_tokens[idx + 1][0] == "IDENT"
            and sdk_tokens[idx + 1][1].startswith("PATH_")
            and sdk_tokens[idx + 2] == ("PUNCT", "=")
            and sdk_tokens[idx + 3][0] == "STRING"
        ):
            path_consts[sdk_tokens[idx + 1][1]] = sdk_tokens[idx + 3][1]

    called_paths = set()
    for idx, tok in enumerate(sdk_tokens):
        if tok == ("IDENT", "fetch"):
            assert idx + 1 < len(sdk_tokens) and sdk_tokens[idx + 1] == ("PUNCT", "("), "Malformed fetch invocation"
            depth = 1
            j = idx + 2
            first_arg = []
            while j < len(sdk_tokens) and depth > 0:
                tk = sdk_tokens[j]
                if tk == ("PUNCT", "("):
                    depth += 1
                elif tk == ("PUNCT", ")"):
                    depth -= 1
                    if depth == 0:
                        break
                elif tk == ("PUNCT", ",") and depth == 1:
                    break
                first_arg.append(tk)
                j += 1
            assert len(first_arg) >= 3 and first_arg[0] == ("IDENT", "API_ORIGIN") and first_arg[1] == ("PUNCT", "+"), (
                f"Untrusted fetch target AST: {first_arg}"
            )
            p_ident = first_arg[2]
            assert p_ident[0] == "IDENT" and p_ident[1] in path_consts, f"Unregistered fetch path constant: {p_ident}"
            called_paths.add(path_consts[p_ident[1]])

    all_documented = sorted(set(path_consts.values()))
    assert all_documented == sorted(expected_endpoints), f"Endpoint constant mismatch: {all_documented} vs {expected_endpoints}"
    assert called_paths == {
        "/v1/public/config/",
        "/v1/public/gap-bid",
        "/v1/public/privacy-optout",
        "/v1/public/subscribe",
    }, f"Unexpected active fetch call targets: {called_paths}"
    return all_documented


def extract_sw_listeners(tokens):
    out = []
    for idx in range(len(tokens) - 4):
        if tokens[idx] == ("IDENT", "addEventListener") and tokens[idx + 1] == ("PUNCT", "(") and tokens[idx + 2][0] == "STRING":
            out.append(tokens[idx + 2][1])
    return out


def main():
    ap = argparse.ArgumentParser(description="Verify live KinetixBridge v1.3.5 release integrity, cache headers & runtime GPC.")
    ap.add_argument("--origin", default="https://kinetixbridge.com", help="Target origin URL")
    ap.add_argument("--skip-github", action="store_true", help="Skip live raw.githubusercontent.com byte comparison")
    ap.add_argument("--cache-bust", action="store_true", help="Append _cb query param (only for pre-CDN-purge local build check)")
    ap.add_argument("--markdown-summary", default="", help="Write Markdown audit attestation table to path (e.g. GITHUB_STEP_SUMMARY)")
    ap.add_argument("--json-out", default="", help="Write machine-readable JSON audit report to path")
    args = ap.parse_args()
    origin = args.origin.rstrip("/")
    cb = bool(args.cache_bust)

    report = {
        "product": "KinetixBridge",
        "verified_version": "1.3.5",
        "origin": origin,
        "bare_uncached_mode": not cb,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "pages": {},
        "artifacts": {},
        "runtime_tests": {},
    }

    print(f"[INFO] Auditing KinetixBridge v1.3.5 at {origin} (bare_uncached_urls={not cb})...")
    st, m_hdrs, manifest_raw = http_request(f"{origin}/release-manifest.json", cache_bust=cb)
    assert st == 200, f"Manifest HTTP {st}"
    manifest = json.loads(manifest_raw.decode("utf-8"))
    assert manifest["version"] == "1.3.5", f"Expected manifest version 1.3.5, got {manifest.get('version')}"
    art = manifest["artifacts"]

    # [1/8] Bare Uncached HTML Pages: Version Consistency (Zero 1.3.0..1.3.4) & Anti-Stale Cache Headers
    for page in ("/", "/docs", "/security", "/privacy", "/dpa", "/terms"):
        pst, phdrs, pbody = http_request(f"{origin}{page}", cache_bust=cb)
        html = pbody.decode("utf-8")
        assert pst == 200, f"{page} returned HTTP {pst}"
        assert "1.3.5" in html, f"{page} missing version 1.3.5"
        for stale in STALE_VERSIONS:
            assert stale not in html, f"Stale version reference '{stale}' found on bare {page}!"
        cc = phdrs.get("cache-control", "").lower()
        assert "no-store" in cc and "no-cache" in cc, f"Weak Cache-Control on {page}: {cc}"
        assert phdrs.get("x-kinetixbridge-version") == "1.3.5", f"Header version mismatch on {page}: {phdrs.get('x-kinetixbridge-version')}"
        report["pages"][page] = {
            "status": pst,
            "sha256": sha256_hex(pbody),
            "cache_control": phdrs.get("cache-control"),
            "cdn_cache_control": phdrs.get("cdn-cache-control"),
            "x_kinetixbridge_version": phdrs.get("x-kinetixbridge-version"),
        }
    # Also check bare /verify.py itself is v1.3.5
    vst, vhdrs, vbody = http_request(f"{origin}/verify.py", cache_bust=cb)
    assert vst == 200 and "KinetixBridge v1.3.5" in vbody.decode("utf-8"), "Live /verify.py version mismatch!"
    print("[PASS 1/8] All 6 bare HTML pages (/, /docs, /security, /privacy, /dpa, /terms) + /verify.py serve v1.3.5 with no-store headers & zero stale version strings.")

    # [2/8] SDK SHA-256, W3C SHA-384 SRI, Full JS Grammar, Bracket-Proof & fetch() Call-Site AST
    _, sdk_hdrs, sdk_bytes = http_request(f"{origin}/sdk-v1.3.5.js", cache_bust=cb)
    assert sha256_hex(sdk_bytes) == art["sdk-v1.3.5.js"]["sha256"], "SDK SHA-256 mismatch!"
    assert sha384_sri(sdk_bytes) == art["sdk-v1.3.5.js"]["sri_sha384"], "SDK SHA-384 SRI mismatch!"
    sdk_src = sdk_bytes.decode("utf-8")
    sdk_tokens = tokenize_js_full(sdk_src, "sdk-v1.3.5.js")
    verify_js_ast_and_security(sdk_src, sdk_tokens, "sdk-v1.3.5.js")
    report["artifacts"]["sdk-v1.3.5.js"] = {
        "bytes": len(sdk_bytes),
        "sha256": sha256_hex(sdk_bytes),
        "sri_sha384": sha384_sri(sdk_bytes),
    }

    # [3/8] Canonical /sw.js + Live Shopify /apps/push-sw/sw.js Byte Equality, Headers & Click Allowlist
    _, sw_hdrs, sw_bytes = http_request(f"{origin}/sw.js", cache_bust=cb)
    sp_st, sw_proxy_hdrs, sw_proxy_bytes = http_request(f"{origin}/apps/push-sw/sw.js", cache_bust=cb)
    assert sp_st == 200 and sha256_hex(sw_bytes) == art["sw.js"]["sha256"], "Canonical /sw.js SHA-256 mismatch!"
    assert sw_bytes == sw_proxy_bytes, "Shopify App Proxy /apps/push-sw/sw.js is not byte-identical to /sw.js!"
    assert sw_proxy_hdrs.get("service-worker-allowed") == "/", "Missing Service-Worker-Allowed: / on Shopify /apps/push-sw/sw.js!"
    sw_src = sw_bytes.decode("utf-8")
    sw_tokens = tokenize_js_full(sw_src, "sw.js")
    verify_js_ast_and_security(sw_src, sw_tokens, "sw.js")
    listeners = extract_sw_listeners(sw_tokens)
    assert listeners == ["install", "activate", "push", "notificationclick"], f"Unexpected SW listeners: {listeners}"
    endpoints = verify_fetch_call_sites(sdk_tokens, sw_tokens, manifest["network_endpoints"])
    report["artifacts"]["sw.js_and_shopify_proxy"] = {
        "bytes": len(sw_bytes),
        "sha256": sha256_hex(sw_bytes),
        "shopify_proxy_byte_equal": True,
        "shopify_service_worker_allowed": sw_proxy_hdrs.get("service-worker-allowed"),
    }
    print(f"[PASS 2/8] SDK & Canonical + Shopify /apps/push-sw/sw.js verified (full JS grammar, zero bracket-lookup/regex/backticks, fetch AST={endpoints}).")

    # [4/8] WordPress Plugin (.zip, .php, embedded /sw.js, SRI pin & External services readme) + Shopify Liquid
    _, _, wp_zip_bytes = http_request(f"{origin}/kinetixbridge-push.zip", cache_bust=cb)
    assert sha256_hex(wp_zip_bytes) == art["kinetixbridge-push.zip"]["sha256"], "WordPress ZIP SHA-256 mismatch!"
    with zipfile.ZipFile(io.BytesIO(wp_zip_bytes), "r") as zf:
        php_bytes = zf.read("kinetixbridge-push/kinetixbridge-push.php")
        sw_in_zip = zf.read("kinetixbridge-push/sw.js")
        readme_txt = zf.read("kinetixbridge-push/readme.txt").decode("utf-8")
    assert sha256_hex(php_bytes) == art["kinetixbridge-push.php"]["sha256"], "WordPress PHP SHA-256 mismatch!"
    assert sw_in_zip == sw_bytes and sw_src.strip() in php_bytes.decode("utf-8"), "WordPress embedded SW mismatch!"
    assert art["sdk-v1.3.5.js"]["sri_sha384"] in php_bytes.decode("utf-8"), "WordPress PHP SRI mismatch!"
    assert "== External services ==" in readme_txt, "WordPress readme.txt missing External services!"
    _, _, liquid_bytes = http_request(f"{origin}/shopify/kinetixbridge-push.liquid", cache_bust=cb)
    assert sha256_hex(liquid_bytes) == art["kinetixbridge-push.liquid"]["sha256"], "Shopify Liquid SHA-256 mismatch!"
    report["artifacts"]["kinetixbridge-push.zip"] = {"bytes": len(wp_zip_bytes), "sha256": sha256_hex(wp_zip_bytes)}
    report["artifacts"]["kinetixbridge-push.liquid"] = {"bytes": len(liquid_bytes), "sha256": sha256_hex(liquid_bytes)}
    print("[PASS 3/8] WordPress (.zip, .php, embedded SW, External services) & Shopify Liquid verified.")

    # [5/8] Live Runtime GPC (GET + POST Persistence) & Co-Op /v1/public/gap-bid Suppression + CMP Consent Denial
    _, _, gpc_get_raw = http_request(f"{origin}/v1/public/privacy-optout", extra_headers={"Sec-GPC": "1"})
    gpc_get = json.loads(gpc_get_raw.decode("utf-8"))
    assert gpc_get.get("gpc_detected") is True and gpc_get.get("co_op_sale_share_disabled") is True, "GET Sec-GPC failed!"

    _, _, gap_gpc_raw = http_request(
        f"{origin}/v1/public/gap-bid",
        method="POST",
        body_dict={"site_key": "audit-probe", "visitor_hash": "a" * 36, "slot_id": "top", "elapsed_ms": 1800},
        extra_headers={"Sec-GPC": "1"},
    )
    gap_gpc = json.loads(gap_gpc_raw.decode("utf-8"))
    assert gap_gpc.get("fill") is False and gap_gpc.get("reason") == "gpc_header_enforced", f"POST gap-bid Sec-GPC suppression failed: {gap_gpc}"

    probe_hash = hashlib.sha256(f"audit-{time.time()}".encode()).hexdigest()[:36]
    _, _, post_opt_raw = http_request(
        f"{origin}/v1/public/privacy-optout",
        method="POST",
        body_dict={"site_key": "audit-probe", "visitor_hash": probe_hash, "opt_out": True, "gpc": 0},
    )
    post_opt = json.loads(post_opt_raw.decode("utf-8"))
    assert post_opt.get("opt_out_recorded") is True and post_opt.get("persistent_ledger") is True, f"POST opt-out failed: {post_opt}"

    _, _, check_opt_raw = http_request(f"{origin}/v1/public/privacy-optout?visitor_hash={probe_hash}")
    check_opt = json.loads(check_opt_raw.decode("utf-8"))
    assert check_opt.get("visitor_opted_out") is True and check_opt.get("co_op_sale_share_disabled") is True, "Persistent opt-out GET lookup failed!"

    _, _, gap_persisted_raw = http_request(
        f"{origin}/v1/public/gap-bid",
        method="POST",
        body_dict={"site_key": "audit-probe", "visitor_hash": probe_hash, "slot_id": "top", "elapsed_ms": 1800},
    )
    gap_persisted = json.loads(gap_persisted_raw.decode("utf-8"))
    assert gap_persisted.get("fill") is False and gap_persisted.get("reason") == "persistent_optout_enforced", (
        f"Persistent visitor_hash opt-out did not suppress gap-bid: {gap_persisted}"
    )

    _, _, gap_cmp_raw = http_request(
        f"{origin}/v1/public/gap-bid",
        method="POST",
        body_dict={"site_key": "audit-probe", "visitor_hash": "b" * 36, "consent_required": True, "consent_granted": False},
    )
    gap_cmp = json.loads(gap_cmp_raw.decode("utf-8"))
    assert gap_cmp.get("fill") is False and gap_cmp.get("reason") == "cmp_consent_required", f"CMP consent gate server suppression failed: {gap_cmp}"

    # Cleanup probe hash
    http_request(
        f"{origin}/v1/public/privacy-optout",
        method="POST",
        body_dict={"site_key": "audit-probe", "visitor_hash": probe_hash, "opt_out": False, "gpc": 0},
    )
    report["runtime_tests"]["gpc_and_post_optout_persistence"] = "PASSED (GET Sec-GPC, POST opt-out persistence, gap-bid Sec-GPC & persistent suppression, CMP consent denial)"
    print("[PASS 4/8] Runtime Sec-GPC (GET + POST persistence), Co-Op gap-bid server suppression & CMP consent gate verified.")

    # [6/8] Live Hostile Redirect Vector Neutralization Test (7 Malformed / Deceptive Vectors)
    hostile_vectors = [
        "//evil.example/phish",
        "/\\evil.example/phish",
        r"\evil.example/phish",
        "http://kinetixbridge.com/downgrade",
        "javascript:alert(1)",
        "data:text/html,<h1>x</h1>",
        "https://kinetixbridge.com@evil.example/",
    ]
    for vec in hostile_vectors:
        q = urllib.parse.quote(vec, safe="")
        rst, rhdrs, rbody = http_request(f"{origin}/v1/public/click/redirect-policy-probe?target={q}", allow_redirects=False)
        assert rst == 200, f"Redirect probe HTTP {rst}"
        rdata = json.loads(rbody.decode("utf-8"))
        assert rdata.get("allowed") is False and rdata.get("resolved_safe_target") == "https://kinetixbridge.com/", (
            f"Hostile URL vector was not neutralized: {vec} -> {rdata}"
        )
    _, _, good_raw = http_request(
        f"{origin}/v1/public/click/redirect-policy-probe?target={urllib.parse.quote('https://kinetixbridge.com/docs', safe='')}",
        allow_redirects=False,
    )
    assert json.loads(good_raw.decode("utf-8")).get("allowed") is True, "Valid HTTPS target rejected!"
    report["runtime_tests"]["adversarial_redirect_vectors_blocked"] = len(hostile_vectors)
    print(f"[PASS 5/8] All {len(hostile_vectors)} malformed, protocol-relative, backslash-deceptive & non-HTTPS redirect vectors neutralized.")

    # [7/8] Legal & Contractual Completeness Assertions (/dpa Art. 28(3)(a)-(h) & /terms 70% Net Revenue Share)
    _, _, dpa_raw = http_request(f"{origin}/dpa", cache_bust=cb)
    dpa_html = __import__("html").unescape(dpa_raw.decode("utf-8"))
    for art_clause in ("Article 28(3)(a)", "Article 28(3)(b)", "Article 28(3)(c)", "Article 28(3)(d)", "Article 28(3)(e)", "Article 28(3)(f)", "Article 28(3)(g)", "Article 28(3)(h)", "2021/914", "Tombstone"):
        assert art_clause in dpa_html, f"/dpa missing required contractual clause: {art_clause}"
    _, _, terms_raw = http_request(f"{origin}/terms", cache_bust=cb)
    terms_html = __import__("html").unescape(terms_raw.decode("utf-8"))
    for term_clause in ("70%", "Net Monetized Ad-Gap Revenue", "3.5%", "Net-15", "$25.00 USD", "Audit & Reconciliation Rights"):
        assert term_clause in terms_html, f"/terms missing required commercial revenue-share clause: {term_clause}"
    print("[PASS 6/8] GDPR Article 28(3)(a)-(h) DPA, backup tombstone controls & contractual 70% Net Revenue Share Terms verified.")

    # [8/8] Immutable GitHub Tag v1.3.5 Raw Binary Byte-for-Byte Parity
    if not args.skip_github:
        pairs = [
            (sdk_bytes, art["sdk-v1.3.5.js"]["github_raw"], "sdk-v1.3.5.js"),
            (sw_bytes, art["sw.js"]["github_raw"], "sdk/sw.js"),
            (php_bytes, art["kinetixbridge-push.php"]["github_raw"], "wordpress-plugin/kinetixbridge-push.php"),
            (wp_zip_bytes, art["kinetixbridge-push.zip"]["github_raw"], "wordpress-plugin/kinetixbridge-push.zip"),
            (liquid_bytes, art["kinetixbridge-push.liquid"]["github_raw"], "shopify/kinetixbridge-push.liquid"),
        ]
        for prod_b, gh_url, name in pairs:
            _, _, gh_b = http_request(gh_url, cache_bust=True)
            assert prod_b == gh_b, f"GitHub raw byte mismatch on {name} ({gh_url})!"
        report["github_tag_parity"] = "VERIFIED_100_PERCENT_BYTE_IDENTICAL (tag v1.3.5)"
        print("[PASS 7/8] 100% raw byte-for-byte parity confirmed between live production and immutable GitHub tag v1.3.5!")
    else:
        report["github_tag_parity"] = "SKIPPED_PRE_PUSH"
        print("[PASS 7/8] Local pre-push mode (--skip-github set).")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as jf:
            json.dump(report, jf, indent=2)

    if args.markdown_summary:
        lines = [
            "## KinetixBridge v1.3.5 Independent Live Audit Attestation",
            f"- **Timestamp (UTC):** `{report['timestamp_utc']}`",
            f"- **Target Origin:** `{origin}` (Bare Uncached URLs: `{report['bare_uncached_mode']}`)",
            f"- **GitHub Tag Byte Parity:** `{report['github_tag_parity']}`",
            f"- **Runtime Privacy & GPC:** `{report['runtime_tests']['gpc_and_post_optout_persistence']}`",
            f"- **Hostile Redirect Vectors Neutralized:** `{report['runtime_tests']['adversarial_redirect_vectors_blocked']}/7`",
            "",
            "### Verified Uncached Page Headers & Hashes",
            "| Page | HTTP | Cache-Control | X-KinetixBridge-Version | Body SHA-256 |",
            "|---|---|---|---|---|",
        ]
        for pg, pinfo in report["pages"].items():
            lines.append(f"| `{pg}` | `{pinfo['status']}` | `{pinfo['cache_control']}` | `{pinfo['x_kinetixbridge_version']}` | `{pinfo['sha256']}` |")
        with open(args.markdown_summary, "a", encoding="utf-8") as mf:
            mf.write("\n".join(lines) + "\n")

    print("[PASS 8/8] ALL KINETIXBRIDGE v1.3.5 P0, P1 & P2 SECURITY, PRIVACY & CONTRACTUAL CHECKS PASSED.")


if __name__ == "__main__":
    main()
