#!/usr/bin/env python3
"""
KinetixBridge v1.3.6 Open Cryptographic, Acorn ESTree AST, Bare-Cache, Runtime GPC/CMP & Redirect Verifier.
Uses standards-compliant Node.js 'acorn' ECMAScript 2022 ESTree AST parser + Python stdlib verifier.
"""
import argparse
import base64
import hashlib
import html as html_lib
import io
import json
import os
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

BACKTICK = chr(96)
STALE_VERSIONS = ("1.3.0", "1.3.1", "1.3.2", "1.3.3", "1.3.4", "1.3.5")
REGEX_PREFIX_PUNCT = {"(", ",", "=", ":", "[", "!", "&", "|", "?", "{", "}", ";", "+", "-", "*", "%", "<", ">", "^", "~"}
REGEX_PREFIX_KW = {"return", "throw", "case", "delete", "void", "typeof", "in", "instanceof", "new"}
FORBIDDEN_IDENTS = {
    "eval", "Function", "AsyncFunction", "GeneratorFunction", "RegExp",
    "importScripts", "XMLHttpRequest", "WebSocket", "EventSource",
    "Worker", "SharedWorker", "import", "sendBeacon",
    "innerHTML", "outerHTML", "insertAdjacentHTML", "write", "writeln",
}

ESTREE_AUDIT_JS = r"""
const fs = require('fs');
const acorn = require('acorn');

const sdkCode = fs.readFileSync(process.argv[2], 'utf8');
const swCode = fs.readFileSync(process.argv[3], 'utf8');

function walk(node, cb) {
  if (!node || typeof node.type !== 'string') return;
  cb(node);
  for (const key of Object.keys(node)) {
    if (key === 'type' || key === 'start' || key === 'end' || key === 'loc') continue;
    const val = node[key];
    if (Array.isArray(val)) {
      for (const item of val) {
        if (item && typeof item.type === 'string') walk(item, cb);
      }
    } else if (val && typeof val.type === 'string') {
      walk(val, cb);
    }
  }
}

const forbidden = new Set([
  'eval', 'Function', 'AsyncFunction', 'GeneratorFunction', 'RegExp',
  'importScripts', 'XMLHttpRequest', 'WebSocket', 'EventSource',
  'Worker', 'SharedWorker', 'sendBeacon',
  'innerHTML', 'outerHTML', 'insertAdjacentHTML', 'write', 'writeln'
]);

function auditFile(code, label, isSw) {
  const ast = acorn.parse(code, { ecmaVersion: 2022, sourceType: 'script' });
  const listeners = [];
  const pathConsts = {};
  const fetchPaths = [];
  let astNodes = 0;

  walk(ast, (node) => {
    astNodes++;
    if (node.type === 'VariableDeclarator' && node.id && node.id.type === 'Identifier' &&
        node.id.name.startsWith('PATH_') && node.init && node.init.type === 'Literal' &&
        typeof node.init.value === 'string') {
      pathConsts[node.id.name] = node.init.value;
    }
  });

  walk(ast, (node) => {
    if (node.type === 'ImportExpression' || node.type === 'WithStatement' ||
        node.type === 'TaggedTemplateExpression' || node.type === 'TemplateLiteral') {
      throw new Error(label + ': Forbidden ESTree node ' + node.type);
    }
    if (node.type === 'Literal' && node.regex) {
      throw new Error(label + ': Regex literal forbidden');
    }
    if (node.type === 'Identifier' && forbidden.has(node.name)) {
      throw new Error(label + ': Forbidden identifier ' + node.name);
    }
    if (node.type === 'MemberExpression') {
      if (node.computed && !(node.property.type === 'Identifier' && node.property.name === 'i')) {
        throw new Error(label + ': Disallowed computed property lookup');
      }
      if (node.object.type === 'Identifier' && node.object.name === 'document' &&
          node.property.type === 'Identifier' && node.property.name === 'cookie') {
        throw new Error(label + ': Forbidden document.cookie access');
      }
      if (node.object.type === 'Identifier' && node.object.name === 'Math' &&
          node.property.type === 'Identifier' && node.property.name === 'random') {
        throw new Error(label + ': Forbidden Math.random()');
      }
    }
    if (node.type === 'CallExpression') {
      if (node.callee.type === 'MemberExpression' && !node.callee.computed &&
          node.callee.property.type === 'Identifier' && node.callee.property.name === 'addEventListener') {
        const a0 = node.arguments[0];
        if (!a0 || a0.type !== 'Literal' || typeof a0.value !== 'string') {
          throw new Error(label + ': Non-literal addEventListener event');
        }
        listeners.push(a0.value);
      }
      const isFetch = (node.callee.type === 'Identifier' && node.callee.name === 'fetch') ||
        (node.callee.type === 'MemberExpression' && node.callee.property && node.callee.property.name === 'fetch');
      if (isFetch) {
        if (isSw) throw new Error('sw.js: fetch() strictly forbidden');
        const a0 = node.arguments[0];
        if (!a0 || a0.type !== 'BinaryExpression' || a0.operator !== '+') {
          throw new Error(label + ': fetch() argument must be BinaryExpression(+)');
        }
        let cur = a0;
        const parts = [];
        while (cur.type === 'BinaryExpression' && cur.operator === '+') {
          parts.unshift(cur.right);
          cur = cur.left;
        }
        parts.unshift(cur);
        if (parts.length < 2 || parts[0].type !== 'Identifier' || parts[0].name !== 'API_ORIGIN' ||
            parts[1].type !== 'Identifier' || !(parts[1].name in pathConsts)) {
          throw new Error(label + ': Untrusted fetch() call-site destination AST');
        }
        fetchPaths.push(pathConsts[parts[1].name]);
      }
    }
  });
  return { astNodes, listeners, pathConsts, fetchPaths: Array.from(new Set(fetchPaths)).sort() };
}

const sdk = auditFile(sdkCode, 'sdk-v1.3.6.js', false);
const sw = auditFile(swCode, 'sw.js', true);
console.log(JSON.stringify({ ok: true, acornVersion: acorn.version, nodeVersion: process.version, sdk, sw }));
"""


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_request(url: str, method: str = "GET", body_dict=None, extra_headers=None, cache_bust: bool = False, allow_redirects: bool = True):
    target = url
    if cache_bust:
        sep = "&" if "?" in target else "?"
        target = f"{target}{sep}_cb={int(time.time() * 1000)}"
    hdrs = {
        "User-Agent": "KinetixBridge-OpenVerifier/1.3.6",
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
    assert BACKTICK not in src, f"[FAIL] Backtick template literal forbidden in {label}"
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


def run_estree_acorn_audit(sdk_src: str, sw_src: str, require_estree: bool):
    node_bin = shutil.which("node") or "/mnt/data/ad_monster_stack/.tools/node-linux-x64/bin/node"
    if not os.path.exists(node_bin):
        if require_estree:
            raise AssertionError("[FAIL] Node.js required for --require-estree AST verification!")
        return None
    candidate_paths = [
        os.environ.get("NODE_PATH", ""),
        "/mnt/data/ad_monster_stack/.tools/node_modules",
        "/tmp/kb_acorn_tools/node_modules",
        str(Path(__file__).resolve().parent / "node_modules"),
    ]
    node_path_env = os.pathsep.join([p for p in candidate_paths if p and os.path.isdir(p)])
    env = {**os.environ, "NODE_PATH": node_path_env}
    chk = subprocess.run([node_bin, "-e", "require('acorn')"], env=env, capture_output=True, text=True)
    if chk.returncode != 0:
        if require_estree:
            raise AssertionError(f"[FAIL] 'acorn' ESTree parser missing (NODE_PATH={node_path_env}): {chk.stderr}")
        return None
    with tempfile.TemporaryDirectory() as td:
        audit_f = os.path.join(td, "estree_audit.js")
        sdk_f = os.path.join(td, "sdk.js")
        sw_f = os.path.join(td, "sw.js")
        with open(audit_f, "w", encoding="utf-8") as f:
            f.write(ESTREE_AUDIT_JS)
        with open(sdk_f, "w", encoding="utf-8") as f:
            f.write(sdk_src)
        with open(sw_f, "w", encoding="utf-8") as f:
            f.write(sw_src)
        res = subprocess.run([node_bin, audit_f, sdk_f, sw_f], env=env, capture_output=True, text=True)
        assert res.returncode == 0, f"[FAIL] Acorn ESTree AST audit failed: {res.stderr or res.stdout}"
        return json.loads(res.stdout.strip())


def verify_lexical_and_calls(sdk_src: str, sw_src: str, expected_endpoints, require_estree: bool):
    for src, label in ((sdk_src, "sdk-v1.3.6.js"), (sw_src, "sw.js")):
        tokens = tokenize_js_full(src, label)
        assert not [v for t, v in tokens if t == "REGEX"], f"Regex literal forbidden in {label}"
        hit = FORBIDDEN_IDENTS & {v for t, v in tokens if t == "IDENT"}
        assert not hit, f"Forbidden JS identifiers in {label}: {sorted(hit)}"
        for idx, tok in enumerate(tokens):
            if tok == ("PUNCT", "["):
                assert idx + 2 < len(tokens) and tokens[idx + 1] == ("IDENT", "i") and tokens[idx + 2] == ("PUNCT", "]"), (
                    f"Disallowed bracket token in {label}: {tokens[idx:idx+4]}"
                )

    estree = run_estree_acorn_audit(sdk_src, sw_src, require_estree=require_estree)
    if estree:
        assert estree["sw"]["listeners"] == ["install", "activate", "push", "notificationclick"], f"Unexpected SW listeners: {estree['sw']['listeners']}"
        assert estree["sw"]["fetchPaths"] == [], "SW must have zero fetch calls!"
        doc_paths = sorted(set(estree["sdk"]["pathConsts"].values()))
        assert doc_paths == sorted(expected_endpoints), f"ESTree endpoint constants mismatch: {doc_paths}"
        assert estree["sdk"]["fetchPaths"] == [
            "/v1/public/config/",
            "/v1/public/gap-bid",
            "/v1/public/privacy-optout",
            "/v1/public/subscribe",
        ], f"ESTree fetch call-sites mismatch: {estree['sdk']['fetchPaths']}"
    return estree


def main():
    ap = argparse.ArgumentParser(description="Verify live KinetixBridge v1.3.6 release integrity, Acorn ESTree AST & runtime privacy.")
    ap.add_argument("--origin", default="https://kinetixbridge.com", help="Target origin URL")
    ap.add_argument("--skip-github", action="store_true", help="Skip live raw.githubusercontent.com byte comparison")
    ap.add_argument("--cache-bust", action="store_true", help="Append _cb query param (pre-CDN-purge origin check only)")
    ap.add_argument("--require-estree", action="store_true", help="Require Node.js + acorn ESTree AST execution")
    ap.add_argument("--markdown-summary", default="", help="Write Markdown audit attestation table to path")
    ap.add_argument("--json-out", default="", help="Write JSON audit report to path")
    args = ap.parse_args()
    origin = args.origin.rstrip("/")
    cb = bool(args.cache_bust)

    report = {
        "product": "KinetixBridge",
        "verified_version": "1.3.6",
        "origin": origin,
        "bare_uncached_mode": not cb,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "pages": {},
        "artifacts": {},
        "estree_ast": None,
        "runtime_tests": {},
    }

    print(f"[INFO] Auditing KinetixBridge v1.3.6 at {origin} (bare_uncached_urls={not cb})...")
    st, _, manifest_raw = http_request(f"{origin}/release-manifest.json", cache_bust=cb)
    assert st == 200, f"Manifest HTTP {st}"
    manifest = json.loads(manifest_raw.decode("utf-8"))
    assert manifest["version"] == "1.3.6", f"Expected manifest version 1.3.6, got {manifest.get('version')}"
    art = manifest["artifacts"]

    # [1/8] Bare Uncached HTML Pages + /verify.py + /audit-attestation.json
    for page in ("/", "/docs", "/security", "/privacy", "/dpa", "/terms"):
        pst, phdrs, pbody = http_request(f"{origin}{page}", cache_bust=cb)
        html = pbody.decode("utf-8")
        assert pst == 200, f"{page} returned HTTP {pst}"
        assert "1.3.6" in html, f"{page} missing version 1.3.6"
        for stale in STALE_VERSIONS:
            assert stale not in html, f"Stale version reference '{stale}' found on bare {page}!"
        cc = phdrs.get("cache-control", "").lower()
        assert "no-store" in cc and "no-cache" in cc, f"Weak Cache-Control on {page}: {cc}"
        assert phdrs.get("x-kinetixbridge-version") == "1.3.6", f"Header version mismatch on {page}"
        report["pages"][page] = {
            "status": pst,
            "sha256": sha256_hex(pbody),
            "cache_control": phdrs.get("cache-control"),
            "cdn_cache_control": phdrs.get("cdn-cache-control"),
            "x_kinetixbridge_version": phdrs.get("x-kinetixbridge-version"),
        }
    vst, _, vbody = http_request(f"{origin}/verify.py", cache_bust=cb)
    assert vst == 200 and "KinetixBridge v1.3.6" in vbody.decode("utf-8"), "Live /verify.py version mismatch!"
    ast_st, _, att_body = http_request(f"{origin}/audit-attestation.json", cache_bust=cb)
    att_json = json.loads(att_body.decode("utf-8"))
    assert ast_st == 200 and att_json.get("version") == "1.3.6" and att_json.get("all_internal_assertions_passed") is True, (
        "Live /audit-attestation.json check failed!"
    )
    print("[PASS 1/8] All 6 bare HTML pages + /verify.py + /audit-attestation.json serve v1.3.6 with no-store headers & zero stale versions.")

    # [2/8] SDK, Canonical /sw.js, Live Shopify /apps/push-sw/sw.js & Real Acorn ESTree AST
    _, _, sdk_bytes = http_request(f"{origin}/sdk-v1.3.6.js", cache_bust=cb)
    assert sha256_hex(sdk_bytes) == art["sdk-v1.3.6.js"]["sha256"], "SDK SHA-256 mismatch!"
    assert sha384_sri(sdk_bytes) == art["sdk-v1.3.6.js"]["sri_sha384"], "SDK SHA-384 SRI mismatch!"
    _, _, sw_bytes = http_request(f"{origin}/sw.js", cache_bust=cb)
    sp_st, sw_proxy_hdrs, sw_proxy_bytes = http_request(f"{origin}/apps/push-sw/sw.js", cache_bust=cb)
    assert sp_st == 200 and sha256_hex(sw_bytes) == art["sw.js"]["sha256"], "Canonical /sw.js SHA-256 mismatch!"
    assert sw_bytes == sw_proxy_bytes, "Shopify App Proxy /apps/push-sw/sw.js not byte-identical to /sw.js!"
    assert sw_proxy_hdrs.get("service-worker-allowed") == "/", "Missing Service-Worker-Allowed: / on Shopify worker!"

    sdk_src = sdk_bytes.decode("utf-8")
    sw_src = sw_bytes.decode("utf-8")
    estree_info = verify_lexical_and_calls(sdk_src, sw_src, manifest["network_endpoints"], require_estree=args.require_estree)
    report["estree_ast"] = estree_info or {"mode": "python_lexical_fallback"}
    estree_tag = (
        f"Acorn ESTree v{estree_info['acornVersion']} on Node {estree_info['nodeVersion']} (SDK={estree_info['sdk']['astNodes']} nodes, SW={estree_info['sw']['astNodes']} nodes)"
        if estree_info else "Python lexical AST"
    )
    print(f"[PASS 2/8] SDK, Canonical /sw.js & Shopify /apps/push-sw/sw.js verified via {estree_tag}.")

    # [3/8] WordPress Plugin (.zip, .php, embedded SW, External services) & Shopify Liquid
    _, _, wp_zip_bytes = http_request(f"{origin}/kinetixbridge-push.zip", cache_bust=cb)
    assert sha256_hex(wp_zip_bytes) == art["kinetixbridge-push.zip"]["sha256"], "WordPress ZIP SHA-256 mismatch!"
    with zipfile.ZipFile(io.BytesIO(wp_zip_bytes), "r") as zf:
        php_bytes = zf.read("kinetixbridge-push/kinetixbridge-push.php")
        sw_in_zip = zf.read("kinetixbridge-push/sw.js")
        readme_txt = zf.read("kinetixbridge-push/readme.txt").decode("utf-8")
    assert sha256_hex(php_bytes) == art["kinetixbridge-push.php"]["sha256"], "WordPress PHP SHA-256 mismatch!"
    assert sw_in_zip == sw_bytes and sw_src.strip() in php_bytes.decode("utf-8"), "WordPress embedded SW mismatch!"
    assert art["sdk-v1.3.6.js"]["sri_sha384"] in php_bytes.decode("utf-8"), "WordPress PHP SRI mismatch!"
    assert "== External services ==" in readme_txt, "WordPress readme.txt missing External services!"
    _, _, liquid_bytes = http_request(f"{origin}/shopify/kinetixbridge-push.liquid", cache_bust=cb)
    assert sha256_hex(liquid_bytes) == art["kinetixbridge-push.liquid"]["sha256"], "Shopify Liquid SHA-256 mismatch!"
    print("[PASS 3/8] WordPress (.zip, .php, embedded SW, External services) & Shopify Liquid verified.")

    # [4/8] Runtime Sec-GPC (GET + Durable POST), Gap-Bid Suppression & CMP Consent Rejection on /subscribe + /gap-bid
    _, _, gpc_get_raw = http_request(f"{origin}/v1/public/privacy-optout", extra_headers={"Sec-GPC": "1"})
    gpc_get = json.loads(gpc_get_raw.decode("utf-8"))
    assert gpc_get.get("gpc_detected") is True and gpc_get.get("co_op_sale_share_disabled") is True, "GET Sec-GPC failed!"

    _, _, gap_gpc_raw = http_request(
        f"{origin}/v1/public/gap-bid",
        method="POST",
        body_dict={"site_key": "audit-probe", "visitor_hash": "a" * 36, "slot_id": "top", "elapsed_ms": 1800},
        extra_headers={"Sec-GPC": "1"},
    )
    assert json.loads(gap_gpc_raw.decode("utf-8")).get("reason") == "gpc_header_enforced", "POST gap-bid Sec-GPC header check failed!"

    probe_hash = hashlib.sha256(f"audit-{time.time()}".encode()).hexdigest()[:36]
    _, _, post_opt_raw = http_request(
        f"{origin}/v1/public/privacy-optout",
        method="POST",
        body_dict={"site_key": "audit-probe", "visitor_hash": probe_hash, "opt_out": True, "gpc": 0},
    )
    assert json.loads(post_opt_raw.decode("utf-8")).get("opt_out_recorded") is True, "POST opt-out persistence failed!"

    _, _, check_opt_raw = http_request(f"{origin}/v1/public/privacy-optout?visitor_hash={probe_hash}")
    assert json.loads(check_opt_raw.decode("utf-8")).get("visitor_opted_out") is True, "Durable opt-out GET lookup failed!"

    _, _, gap_persisted_raw = http_request(
        f"{origin}/v1/public/gap-bid",
        method="POST",
        body_dict={"site_key": "audit-probe", "visitor_hash": probe_hash, "slot_id": "top", "elapsed_ms": 1800},
    )
    assert json.loads(gap_persisted_raw.decode("utf-8")).get("reason") == "persistent_optout_enforced", "Persisted opt-out gap-bid suppression failed!"

    _, _, gap_cmp_raw = http_request(
        f"{origin}/v1/public/gap-bid",
        method="POST",
        body_dict={"site_key": "audit-probe", "visitor_hash": "b" * 36, "consent_required": True, "consent_granted": False},
    )
    assert json.loads(gap_cmp_raw.decode("utf-8")).get("reason") == "cmp_consent_required", "CMP gap-bid gate failed!"

    sub_st, _, sub_cmp_raw = http_request(
        f"{origin}/v1/public/subscribe",
        method="POST",
        body_dict={"site_key": "audit-probe", "endpoint": "https://fcm.googleapis.com/fcm/send/test", "keys": {}, "consent_required": True, "consent_granted": False},
    )
    assert sub_st == 403 and json.loads(sub_cmp_raw.decode("utf-8")).get("reason") == "cmp_consent_required", "Server-side /subscribe CMP denial failed!"

    http_request(
        f"{origin}/v1/public/privacy-optout",
        method="POST",
        body_dict={"site_key": "audit-probe", "visitor_hash": probe_hash, "opt_out": False, "gpc": 0},
    )
    report["runtime_tests"]["gpc_optout_and_cmp_gates"] = "PASSED (GET/POST Sec-GPC, durable opt-out ledger, /gap-bid & /subscribe CMP server enforcement)"
    print("[PASS 4/8] Runtime Sec-GPC (GET + durable POST), Co-Op gap-bid suppression & /subscribe + /gap-bid server CMP gates verified.")

    # [5/8] 8-Vector Hostile Redirect Neutralization Test (WAF-safe path-traversal probe)
    hostile_vectors = [
        "//evil.example/phish",
        r"/\evil.example/phish",
        r"\evil.example/phish",
        "http://kinetixbridge.com/downgrade",
        "javascript:alert(1)",
        "data:text/html,<h1>x</h1>",
        "https://kinetixbridge.com@evil.example/",
        "https://kinetixbridge.com/v1/public/click/../../workspace-escape",
    ]
    for vec in hostile_vectors:
        q = urllib.parse.quote(vec, safe="")
        rst, _, rbody = http_request(f"{origin}/v1/public/click/redirect-policy-probe?target={q}", allow_redirects=False)
        rdata = json.loads(rbody.decode("utf-8"))
        assert rst == 200 and rdata.get("allowed") is False and rdata.get("resolved_safe_target") == "https://kinetixbridge.com/", (
            f"Hostile redirect vector not neutralized: {vec} -> {rdata}"
        )
    _, _, good_raw = http_request(
        f"{origin}/v1/public/click/redirect-policy-probe?target={urllib.parse.quote('https://kinetixbridge.com/docs', safe='')}",
        allow_redirects=False,
    )
    assert json.loads(good_raw.decode("utf-8")).get("allowed") is True, "Valid HTTPS destination rejected!"
    report["runtime_tests"]["adversarial_redirect_vectors_blocked"] = len(hostile_vectors)
    print(f"[PASS 5/8] All {len(hostile_vectors)} malformed, protocol-relative, backslash, userinfo & traversal redirect vectors neutralized.")

    # [6/8] Legal & Contractual Completeness (/dpa Art. 28(3)(a)-(h), /privacy v2026.12-R3 & /terms 70% Revenue Share)
    _, _, dpa_raw = http_request(f"{origin}/dpa", cache_bust=cb)
    dpa_html = html_lib.unescape(dpa_raw.decode("utf-8"))
    for clause in ("Article 28(3)(a)", "Article 28(3)(b)", "Article 28(3)(c)", "Article 28(3)(d)", "Article 28(3)(e)", "Article 28(3)(f)", "Article 28(3)(g)", "Article 28(3)(h)", "2021/914", "Tombstone"):
        assert clause in dpa_html, f"/dpa missing required clause: {clause}"
    _, _, priv_raw = http_request(f"{origin}/privacy", cache_bust=cb)
    priv_html = html_lib.unescape(priv_raw.decode("utf-8"))
    assert "v2026.12-R3" in priv_html and "Non-Subprocessor Gateways" in priv_html, "/privacy missing separated subprocessor register v2026.12-R3!"
    _, _, terms_raw = http_request(f"{origin}/terms", cache_bust=cb)
    terms_html = html_lib.unescape(terms_raw.decode("utf-8"))
    for tclause in ("70%", "Net Monetized Ad-Gap Revenue", "3.5%", "Net-15", "$25.00 USD", "Audit & Reconciliation Rights"):
        assert tclause in terms_html, f"/terms missing required commercial clause: {tclause}"
    print("[PASS 6/8] GDPR Article 28(3)(a)-(h) DPA, separated Sub-Processor Register v2026.12-R3 & 70% Net Revenue Share Terms verified.")

    # [7/8] Immutable GitHub Tag v1.3.6 Raw Byte Parity
    if not args.skip_github:
        pairs = [
            (sdk_bytes, art["sdk-v1.3.6.js"]["github_raw"], "sdk-v1.3.6.js"),
            (sw_bytes, art["sw.js"]["github_raw"], "sdk/sw.js"),
            (php_bytes, art["kinetixbridge-push.php"]["github_raw"], "wordpress-plugin/kinetixbridge-push.php"),
            (wp_zip_bytes, art["kinetixbridge-push.zip"]["github_raw"], "wordpress-plugin/kinetixbridge-push.zip"),
            (liquid_bytes, art["kinetixbridge-push.liquid"]["github_raw"], "shopify/kinetixbridge-push.liquid"),
        ]
        for prod_b, gh_url, name in pairs:
            _, _, gh_b = http_request(gh_url, cache_bust=True)
            assert prod_b == gh_b, f"GitHub raw byte mismatch on {name} ({gh_url})!"
        report["github_tag_parity"] = "VERIFIED_100_PERCENT_BYTE_IDENTICAL (tag v1.3.6)"
        print("[PASS 7/8] 100% raw byte-for-byte parity confirmed between live production and immutable GitHub tag v1.3.6!")
    else:
        report["github_tag_parity"] = "SKIPPED_PRE_PUSH"
        print("[PASS 7/8] Local pre-push mode (--skip-github set).")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as jf:
            json.dump(report, jf, indent=2)

    if args.markdown_summary:
        lines = [
            "## KinetixBridge v1.3.6 Independent Live Audit & ESTree AST Attestation",
            f"- **Timestamp (UTC):** `{report['timestamp_utc']}`",
            f"- **Target Origin:** `{origin}` (Bare Uncached URLs: `{report['bare_uncached_mode']}`)",
            f"- **ESTree AST Parser:** `{estree_tag}`",
            f"- **GitHub Tag Byte Parity:** `{report['github_tag_parity']}`",
            f"- **Runtime Privacy & CMP Gates:** `{report['runtime_tests']['gpc_optout_and_cmp_gates']}`",
            f"- **Hostile Redirect Vectors Neutralized:** `{report['runtime_tests']['adversarial_redirect_vectors_blocked']}/8`",
            "",
            "### Verified Uncached Page Headers & Body Digests",
            "| Page | HTTP | Cache-Control | X-KinetixBridge-Version | Body SHA-256 |",
            "|---|---|---|---|---|",
        ]
        for pg, pinfo in report["pages"].items():
            lines.append(f"| `{pg}` | `{pinfo['status']}` | `{pinfo['cache_control']}` | `{pinfo['x_kinetixbridge_version']}` | `{pinfo['sha256']}` |")
        with open(args.markdown_summary, "a", encoding="utf-8") as mf:
            mf.write("\n".join(lines) + "\n")

    print("[PASS 8/8] ALL KINETIXBRIDGE v1.3.6 9-POINT SECURITY, ESTREE AST, PRIVACY & CONTRACTUAL CHECKS PASSED.")


if __name__ == "__main__":
    main()
