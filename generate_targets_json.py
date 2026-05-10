#!/usr/bin/env python3
"""
Generate sophisticated WAF test targets for vegeta (JSON format).

Transforms simple GET ?test= payloads into multi-vector attack requests with:
- Realistic browser / API / mobile headers
- POST bodies (form, JSON, multipart, chunked)
- Header injection (User-Agent, Referer, Cookie, X-Forwarded-For)
- Path-based delivery
- Payload obfuscation (double encoding, case mixing)
- Benign baseline traffic (~25%)

Usage: python3 generate_targets_json.py <targets.http> <host> [seed]
Output: vegeta-compatible JSON format targets (use with -format=json)
"""

import sys
import os
import random
import urllib.parse
import re
import json
import base64

# ─── Configuration ───────────────────────────────────────────────────────────

MAX_PAYLOADS = int(os.environ.get("MAX_PAYLOADS", "3000"))
VARIANTS_PER_PAYLOAD = int(os.environ.get("VARIANTS_PER_PAYLOAD", "6"))
BENIGN_RATIO = float(os.environ.get("BENIGN_RATIO", "0.10"))

# ─── Header Templates ────────────────────────────────────────────────────────

BROWSER_HEADERS = {
    "User-Agent": ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"],
    "Accept": ["text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8"],
    "Accept-Language": ["en-US,en;q=0.9"],
    "Accept-Encoding": ["gzip, deflate, br"],
    "Sec-Ch-Ua": ['"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"'],
    "Sec-Ch-Ua-Mobile": ["?0"],
    "Sec-Ch-Ua-Platform": ['"macOS"'],
    "Sec-Fetch-Dest": ["document"],
    "Sec-Fetch-Mode": ["navigate"],
    "Sec-Fetch-Site": ["none"],
    "Sec-Fetch-User": ["?1"],
    "Upgrade-Insecure-Requests": ["1"],
    "Dnt": ["1"],
    "Connection": ["keep-alive"],
}

MOBILE_HEADERS = {
    "User-Agent": ["Mozilla/5.0 (iPhone; CPU iPhone OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1"],
    "Accept": ["text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"],
    "Accept-Language": ["en-US,en;q=0.9"],
    "Accept-Encoding": ["gzip, deflate, br"],
    "Sec-Fetch-Dest": ["document"],
    "Sec-Fetch-Mode": ["navigate"],
    "Connection": ["keep-alive"],
}

API_HEADERS = {
    "User-Agent": ["python-requests/2.31.0"],
    "Accept": ["application/json"],
    "Accept-Encoding": ["gzip, deflate"],
    "Connection": ["keep-alive"],
}

BOT_HEADERS = {
    "User-Agent": ["Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"],
    "Accept": ["text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"],
    "Accept-Encoding": ["gzip, deflate, br"],
}

HEADER_POOLS = [BROWSER_HEADERS, MOBILE_HEADERS, API_HEADERS, BOT_HEADERS]

# ─── Benign Traffic Data ─────────────────────────────────────────────────────

BENIGN_PATHS = [
    "/", "/home", "/about", "/contact", "/products", "/services",
    "/blog", "/faq", "/pricing", "/docs", "/api/v1/status", "/api/v1/health",
    "/search", "/login", "/register", "/dashboard", "/profile", "/settings",
    "/css/main.css", "/js/app.js", "/images/logo.png", "/assets/bundle.js",
    "/favicon.ico", "/robots.txt", "/sitemap.xml", "/manifest.json",
]

BENIGN_QUERIES = [
    "page=1", "lang=en", "sort=asc", "filter=all", "q=hello+world",
    "category=news", "id=12345", "token=abc123def456", "redirect=/dashboard",
    "theme=dark", "limit=20", "offset=0", "format=json", "v=2.1.0",
]

# ─── Payload Extraction ──────────────────────────────────────────────────────

PAYLOAD_RE = re.compile(r"GET\s+https://TARGET_HOST/\?test=(.*)$")


def extract_payloads(path):
    payloads = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            m = PAYLOAD_RE.match(line)
            if m:
                payloads.append(m.group(1))
    return payloads


# ─── Payload Transformations ───────────────────────────────────────────────────

def tx_original(p):
    return p


def tx_double_encode(p):
    return p.replace("%", "%25").replace(".", "%252e").replace("/", "%252f")


def tx_mixed_case(p):
    def flip(m):
        h = m.group(1)
        return "%" + "".join(random.choice([c.upper(), c.lower()]) for c in h)
    return re.sub(r"%([0-9a-fA-F]{2})", flip, p)


def tx_space_obfuscation(p):
    p = p.replace("%20", "%09")
    p = p.replace("+", "%0b")
    if re.search(r"(union|select|order|and|or)\s", p, re.I):
        p = re.sub(r"(union|select|order|and|or)(\s+)", r"\1/**/", p, flags=re.I)
    return p


def tx_path_expand(p):
    if ".." in p:
        p = p.replace("../", "....//").replace("..%2f", "....%2f%2f")
    return p


def tx_null_inject(p):
    if len(p) > 80 and "%00" not in p:
        pos = random.randint(40, min(len(p) - 10, 120))
        p = p[:pos] + "%00" + p[pos:]
    return p


def tx_overlong_utf8(p):
    p = p.replace(".", "%c0%2e").replace("/", "%c0%af")
    return p


TRANSFORMATIONS = [
    tx_original,
    tx_double_encode,
    tx_mixed_case,
    tx_space_obfuscation,
    tx_path_expand,
    tx_null_inject,
    tx_overlong_utf8,
]


def obfuscate(payload):
    transforms = random.sample(TRANSFORMATIONS, k=random.randint(1, 2))
    for t in transforms:
        payload = t(payload)
    return payload


# ─── Target Helpers ──────────────────────────────────────────────────────────


def make_target(method, url, headers, body=None):
    target = {"method": method, "url": url, "header": headers}
    if body is not None:
        target["body"] = base64.b64encode(body).decode("ascii")
    return target


def merge_headers(*hdrs):
    merged = {}
    for h in hdrs:
        for k, v in h.items():
            merged[k] = list(v)
    return merged


# ─── Request Builders ──────────────────────────────────────────────────────────


def build_get_query(host, payload):
    headers = merge_headers(random.choice(HEADER_POOLS))
    referer = f"https://{host}/search?q={urllib.parse.quote(random.choice(['products', 'news', 'docs', 'api']))}"
    headers["Referer"] = [referer]
    url = f"https://{host}/?test={payload}&source=search&ref={random.randint(1000, 9999)}"
    return make_target("GET", url, headers)


def build_get_path(host, payload):
    headers = merge_headers(random.choice(HEADER_POOLS))
    # Fully encode so %uXXXX sequences become %25uXXXX (valid URL)
    path_payload = urllib.parse.quote(payload, safe="/")
    url = f"https://{host}/api/v2/resource/{path_payload}/detail"
    return make_target("GET", url, headers)


def build_post_form(host, payload):
    headers = merge_headers(random.choice(HEADER_POOLS))
    body_str = f"test={urllib.parse.quote(payload, safe='')}&action=submit&csrf_token=abc123&_={random.randint(1000, 9999)}"
    body = body_str.encode("utf-8")
    headers["Content-Type"] = ["application/x-www-form-urlencoded"]
    headers["Content-Length"] = [str(len(body))]
    return make_target("POST", f"https://{host}/form/submit", headers, body)


def build_post_json(host, payload):
    headers = merge_headers(random.choice(HEADER_POOLS))
    safe = payload.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    body_str = f'{{"input": "{safe}", "action": "search", "count": {random.randint(1, 50)}}}'
    body = body_str.encode("utf-8")
    headers["Content-Type"] = ["application/json"]
    headers["Content-Length"] = [str(len(body))]
    return make_target("POST", f"https://{host}/api/v2/query", headers, body)


def build_post_multipart(host, payload):
    headers = merge_headers(random.choice(HEADER_POOLS))
    boundary = "----WebKitFormBoundary" + "".join(
        random.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", k=16)
    )
    raw_payload = urllib.parse.unquote(payload)
    if len(raw_payload) > 2000:
        raw_payload = raw_payload[:2000]
    body_parts = [
        f"------{boundary}",
        'Content-Disposition: form-data; name="test"',
        "",
        raw_payload,
        f"------{boundary}",
        'Content-Disposition: form-data; name="file"; filename="report.txt"',
        "Content-Type: text/plain",
        "",
        " harmless attachment content ",
        f"------{boundary}--",
    ]
    body_str = "\n".join(body_parts)
    body = body_str.encode("utf-8")
    headers["Content-Type"] = [f"multipart/form-data; boundary=----{boundary}"]
    headers["Content-Length"] = [str(len(body))]
    return make_target("POST", f"https://{host}/upload", headers, body)


def build_post_chunked(host, payload):
    headers = merge_headers(random.choice(HEADER_POOLS))
    body_str = f"test={urllib.parse.quote(payload, safe='')}&action=search"
    body = body_str.encode("utf-8")
    chunk_size = hex(len(body))[2:]
    chunked_str = f"{chunk_size}\r\n{body_str}\r\n0\r\n\r\n"
    chunked_body = chunked_str.encode("utf-8")
    headers["Content-Type"] = ["application/x-www-form-urlencoded"]
    headers["Transfer-Encoding"] = ["chunked"]
    return make_target("POST", f"https://{host}/api/v1/data", headers, chunked_body)


def _sanitize_header(val):
    """Strip control chars so Go's net/http accepts the header value."""
    return "".join(ch if 0x20 <= ord(ch) <= 0x7E or ch in "\t" else " " for ch in val)


def build_header_ua(host, payload):
    headers = merge_headers(BROWSER_HEADERS)
    decoded = urllib.parse.unquote(payload)
    if len(decoded) > 300:
        decoded = decoded[:300]
    headers["User-Agent"] = [_sanitize_header(decoded)]
    return make_target("GET", f"https://{host}/tracker.gif?e=pageview", headers)


def build_header_referer(host, payload):
    headers = merge_headers(BROWSER_HEADERS)
    decoded = urllib.parse.unquote(payload)
    if len(decoded) > 800:
        decoded = decoded[:800]
    encoded = urllib.parse.quote(decoded, safe="")
    headers["Referer"] = [f"https://evil.example.com/{encoded}"]
    return make_target("GET", f"https://{host}/article/12345", headers)


def build_header_xff(host, payload):
    headers = merge_headers(API_HEADERS)
    decoded = urllib.parse.unquote(payload)
    if len(decoded) > 500:
        decoded = decoded[:500]
    headers["X-Forwarded-For"] = [_sanitize_header(decoded)]
    headers["X-Real-Ip"] = [f"10.0.0.{random.randint(1, 254)}"]
    return make_target("GET", f"https://{host}/admin/dashboard", headers)


def build_cookie(host, payload):
    headers = merge_headers(BROWSER_HEADERS)
    decoded = urllib.parse.unquote(payload)
    if len(decoded) > 3000:
        decoded = decoded[:3000]
    safe = _sanitize_header(decoded)
    cookie = (
        f"session=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.{random.randint(1000, 9999)}; "
        f"pref=dark; "
        f"test={urllib.parse.quote(safe, safe='')}; "
        f"visited={random.randint(1, 9)}"
    )
    headers["Cookie"] = [cookie]
    return make_target("GET", f"https://{host}/dashboard", headers)


# ─── Benign Request Builder ────────────────────────────────────────────────────


def build_benign(host):
    headers = merge_headers(random.choice(HEADER_POOLS))
    path = random.choice(BENIGN_PATHS)
    if random.random() < 0.4:
        query = random.choice(BENIGN_QUERIES)
        url = f"https://{host}{path}?{query}"
    else:
        url = f"https://{host}{path}"
    if random.random() < 0.3:
        headers["Referer"] = [f"https://{host}/"]
    return make_target("GET", url, headers)


# ─── Main ────────────────────────────────────────────────────────────────────

VARIANT_BUILDERS = [
    build_get_query,
    build_get_path,
    build_post_form,
    build_post_json,
    build_post_multipart,
    build_post_chunked,
    build_header_ua,
    build_header_referer,
    build_header_xff,
    build_cookie,
]


def main():
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} <targets.http> <host> [seed]", file=sys.stderr)
        sys.exit(1)

    targets_file = sys.argv[1]
    host = sys.argv[2]
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 42

    random.seed(seed)

    print(f"# Generating sophisticated targets for {host}", file=sys.stderr)
    print(f"# MAX_PAYLOADS={MAX_PAYLOADS}, VARIANTS={VARIANTS_PER_PAYLOAD}, BENIGN={BENIGN_RATIO}", file=sys.stderr)

    payloads = extract_payloads(targets_file)
    if not payloads:
        print("Error: no payloads extracted.", file=sys.stderr)
        sys.exit(1)

    print(f"# Extracted {len(payloads)} original payloads", file=sys.stderr)

    if 0 < MAX_PAYLOADS < len(payloads):
        payloads = random.sample(payloads, MAX_PAYLOADS)
        print(f"# Sampled down to {len(payloads)} payloads", file=sys.stderr)

    attack_requests = []
    for raw in payloads:
        payload = obfuscate(raw)
        builders = random.sample(VARIANT_BUILDERS, k=min(VARIANTS_PER_PAYLOAD, len(VARIANT_BUILDERS)))
        for b in builders:
            attack_requests.append(b(host, payload))

    benign_count = int(len(attack_requests) * BENIGN_RATIO)
    benign_requests = [build_benign(host) for _ in range(benign_count)]

    all_requests = attack_requests + benign_requests
    random.shuffle(all_requests)

    print(f"# Attack: {len(attack_requests)} | Benign: {len(benign_requests)} | Total: {len(all_requests)}", file=sys.stderr)

    # Output one JSON target per line (vegeta -format=json)
    for req in all_requests:
        sys.stdout.write(json.dumps(req, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    main()
