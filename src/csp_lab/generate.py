"""Synthetic HAR generator: fake sites on example.com, example.net and .test with seeded faults.

Every value is made up. Each site gets a label listing the faults injected and the rule ids the
analyzer is expected to raise, so the eval can score precision and recall per rule.
"""

from __future__ import annotations

import base64
import json
import random
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

# fault -> rule ids it should trigger
FAULTS: dict[str, set[str]] = {
    "no_csp": {"CSP-MISSING", "CSP-XFO-ONLY"},
    "report_only": {"CSP-REPORT-ONLY", "CSP-XFO-ONLY"},
    "object_src": {"CSP-OBJECT-SRC"},
    "base_uri": {"CSP-BASE-URI"},
    "unsafe_inline": {"CSP-UNSAFE-INLINE"},
    "unsafe_eval": {"CSP-UNSAFE-EVAL"},
    "wildcard_script": {"CSP-WILDCARD-SCRIPT"},
    "broad_host": {"CSP-BROAD-HOST"},
    "risky_host": {"CSP-RISKY-HOST"},
    "framing": {"CSP-FRAMING"},
    "nonce_reuse": {"CSP-NONCE-REUSE"},
    "nonce_weak": {"CSP-NONCE-WEAK"},
    "deprecated": {"CSP-DEPRECATED"},
    "unknown_directive": {"CSP-UNKNOWN-DIRECTIVE"},
    "duplicate": {"CSP-DUPLICATE"},
    "invalid_source": {"CSP-INVALID-SOURCE"},
    "hsts_missing": {"HSTS-MISSING"},
    "hsts_short": {"HSTS-SHORT"},
    "hsts_preload": {"HSTS-PRELOAD"},
    "hsts_invalid": {"HSTS-INVALID"},
    "nosniff": {"XCTO-MISSING"},
    "referrer": {"REFERRER-UNSAFE"},
    "permissions": {"PP-WILDCARD"},
    "pp_invalid": {"PP-INVALID"},
    "coop": {"COOP-MISSING"},
    "cors_reflect": {"CORS-REFLECT"},
    "cors_null": {"CORS-NULL"},
    "cookie_secure": {"COOKIE-SECURE"},
    "cookie_httponly": {"COOKIE-HTTPONLY"},
    "cookie_samesite_none": {"COOKIE-SAMESITE-NONE"},
    "cookie_samesite_missing": {"COOKIE-SAMESITE-MISSING"},
    "cookie_prefix": {"COOKIE-PREFIX"},
    "cache_auth": {"CACHE-AUTH"},
}
# Only one fault per group can apply to a site.
GROUPS = [
    {"no_csp", "report_only"},
    {"unsafe_inline", "nonce_reuse"},
    {"unsafe_inline", "nonce_weak"},
    {"hsts_missing", "hsts_short", "hsts_preload", "hsts_invalid"},
    {"permissions", "pp_invalid"},
    {"cors_reflect", "cors_null"},
]
# Faults that change policy content: meaningless when the page sends no CSP at all.
CSP_CONTENT = {"object_src", "base_uri", "unsafe_inline", "unsafe_eval", "wildcard_script", "broad_host",
               "risky_host", "framing", "nonce_reuse", "nonce_weak", "deprecated", "unknown_directive",
               "duplicate", "invalid_source"}
# frame-ancestors is only read from an enforced policy.
NEEDS_ENFORCED_CSP = {"framing"}
NAMES = ["shop", "news", "portal", "bank", "mail", "docs", "forum", "media", "travel", "games", "health", "learn",
         "store", "status", "wiki", "support", "jobs", "photos", "music", "recipes"]
DOMAINS = ["example.com", "example.net", "test"]
BASE_TIME = datetime(2026, 1, 15, 12, 0, 0, tzinfo=UTC)


@dataclass
class SiteSpec:
    host: str
    faults: list[str] = field(default_factory=list)

    @property
    def expected(self) -> set[str]:
        out: set[str] = set()
        for f in self.faults:
            out |= FAULTS[f]
        return out


def _nonce(rng: random.Random, nbytes: int = 16) -> str:
    return base64.b64encode(rng.getrandbits(nbytes * 8).to_bytes(nbytes, "big")).decode()


def pick_faults(rng: random.Random, k: int) -> list[str]:
    chosen: list[str] = []
    pool = sorted(FAULTS)
    rng.shuffle(pool)
    for f in pool:
        if len(chosen) >= k:
            break
        if any(f in g and set(chosen) & (g - {f}) for g in GROUPS):
            continue
        if f in NEEDS_ENFORCED_CSP and set(chosen) & {"no_csp", "report_only"}:
            continue
        if f in {"no_csp", "report_only"} and set(chosen) & NEEDS_ENFORCED_CSP:
            continue
        if (f == "no_csp" and set(chosen) & CSP_CONTENT) or (f in CSP_CONTENT and "no_csp" in chosen):
            continue
        chosen.append(f)
    return sorted(chosen)


def build_policy(site: SiteSpec, nonce: str) -> str:
    f = set(site.faults)
    script = ["'self'", "'unsafe-inline'"] if "unsafe_inline" in f else [f"'nonce-{nonce}'", "'strict-dynamic'"]
    strict_needed_off = f & {"wildcard_script", "broad_host", "risky_host"}
    if strict_needed_off and "'strict-dynamic'" in script:
        script.remove("'strict-dynamic'")
        script.append("'self'")
    if "wildcard_script" in f:
        script.append(random.Random(site.host).choice(["https:", "*", "data:"]))
    if "broad_host" in f:
        script.append(random.Random(site.host + "b").choice(["*.test", "https://*"]))
    if "risky_host" in f:
        script.append(random.Random(site.host + "r").choice(["jsonp.example.net", "https://uploads.example.net"]))
    if "unsafe_eval" in f:
        script.append("'unsafe-eval'")
    if "invalid_source" in f:
        script.append("'unsafe_inline'")
    parts = ["default-src 'self'", "script-src " + " ".join(script)]
    if "object_src" not in f:
        parts.append("object-src 'none'")
    if "base_uri" not in f:
        parts.append("base-uri 'none'")
    if "framing" not in f and not f & {"no_csp", "report_only"}:
        parts.append("frame-ancestors 'self'")
    parts += [f"style-src 'self' 'nonce-{nonce}'", "img-src 'self' data:", f"connect-src 'self' https://api.{site.host}",
              "form-action 'self'"]
    if "deprecated" in f:
        parts.append("report-uri /csp-report")
    if "unknown_directive" in f:
        parts.append("scirpt-src 'self'")
    if "duplicate" in f:
        parts.append("img-src *")
    return "; ".join(parts)


def _h(name: str, value: str) -> dict:
    return {"name": name, "value": value}


def _entry(t: datetime, method: str, url: str, req_headers: list[dict], status: int, resp_headers: list[dict],
           mime: str, rtype: str, size: int) -> dict:
    return {
        "startedDateTime": t.isoformat().replace("+00:00", "Z"),
        "time": 42,
        "request": {"method": method, "url": url, "httpVersion": "HTTP/2", "headers": req_headers,
                    "queryString": [], "cookies": [], "headersSize": -1, "bodySize": 0},
        "response": {"status": status, "statusText": "OK" if status == 200 else "", "httpVersion": "HTTP/2",
                     "headers": resp_headers, "cookies": [], "content": {"size": size, "mimeType": mime},
                     "redirectURL": "", "headersSize": -1, "bodySize": size},
        "cache": {},
        "timings": {"blocked": 1, "dns": 0, "connect": 0, "ssl": 0, "send": 1, "wait": 30, "receive": 10},
        "_resourceType": rtype,
    }


def build_har(site: SiteSpec, rng: random.Random, t0: datetime) -> dict:
    f = set(site.faults)
    host = site.host
    base = f"https://{host}"
    weak = "nonce_weak" in f
    n1 = _nonce(rng, 8 if weak else 16)
    n2 = n1 if "nonce_reuse" in f else _nonce(rng, 8 if weak else 16)
    session = _nonce(rng, 18)

    def doc_headers(nonce: str, login: bool) -> list[dict]:
        hs = [_h("content-type", "text/html; charset=utf-8"), _h("cache-control", "private, no-cache")]
        policy = build_policy(site, nonce)
        if "no_csp" in f:
            hs.append(_h("x-frame-options", "DENY"))
        elif "report_only" in f:
            hs.append(_h("content-security-policy-report-only", policy))
            hs.append(_h("x-frame-options", "DENY"))
        else:
            hs.append(_h("content-security-policy", policy))
        hsts = {"hsts_missing": None, "hsts_short": "max-age=86400; includeSubDomains",
                "hsts_preload": "max-age=31536000; preload", "hsts_invalid": "max-age=one-year"}
        key = next((k for k in hsts if k in f), None)
        value = hsts[key] if key else "max-age=63072000; includeSubDomains; preload"
        if value:
            hs.append(_h("strict-transport-security", value))
        hs.append(_h("x-content-type-options", "nosniff"))
        hs.append(_h("referrer-policy", "unsafe-url" if "referrer" in f else "strict-origin-when-cross-origin"))
        pp = "camera=*, microphone=()" if "permissions" in f else (
            "camera=(), geolocation=(self" if "pp_invalid" in f else "camera=(), microphone=(), geolocation=(self)")
        hs.append(_h("permissions-policy", pp))
        if "coop" not in f:
            hs.append(_h("cross-origin-opener-policy", "same-origin"))
        if login:
            sess = f"__Host-session={session}; Secure; Path=/; SameSite=Lax"
            if "cookie_httponly" not in f:
                sess += "; HttpOnly"
            hs.append(_h("set-cookie", sess))
            theme = "theme=dark; Path=/; SameSite=Lax" + ("" if "cookie_secure" in f else "; Secure")
            hs.append(_h("set-cookie", theme))
            if "cookie_samesite_none" in f:
                hs.append(_h("set-cookie", "embed_pref=1; Path=/; SameSite=None"))
            if "cookie_samesite_missing" in f:
                hs.append(_h("set-cookie", "lang=en; Secure; Path=/"))
            if "cookie_prefix" in f:
                hs.append(_h("set-cookie", f"__Host-csrf={_nonce(rng, 12)}; Secure; HttpOnly; Path=/; Domain={host}; "
                                           "SameSite=Strict"))
        return hs

    ua = _h("user-agent", "csp-lab-synthetic/1.0")
    cookie = _h("cookie", f"__Host-session={session}; theme=dark")
    static = [_h("x-content-type-options", "nosniff"), _h("cache-control", "public, max-age=31536000, immutable")]
    entries = []
    t = t0
    entries.append(_entry(t, "GET", f"{base}/", [ua], 200, doc_headers(n1, True), "text/html", "document", 5120))
    t += timedelta(milliseconds=120)
    js_headers = [_h("content-type", "text/javascript")] + (
        [h for h in static if h["name"] != "x-content-type-options"] if "nosniff" in f else static)
    entries.append(_entry(t, "GET", f"{base}/static/app.js", [ua], 200, js_headers, "text/javascript", "script",
                          20480))
    entries.append(_entry(t, "GET", f"{base}/static/site.css", [ua], 200,
                          [_h("content-type", "text/css"), *static], "text/css", "stylesheet", 4096))
    entries.append(_entry(t, "GET", f"{base}/static/logo.png", [ua], 200,
                          [_h("content-type", "image/png"), *static], "image/png", "image", 2048))
    entries.append(_entry(t, "GET", f"https://cdn.{host}/fonts/body.woff2", [ua], 200,
                          [_h("content-type", "font/woff2"), _h("access-control-allow-origin", "*"), *static],
                          "font/woff2", "font", 30000))
    t += timedelta(milliseconds=300)
    api_req = [ua, cookie, _h("origin", "https://attacker.test" if "cors_reflect" in f else base)]
    api_resp = [_h("content-type", "application/json"), _h("x-content-type-options", "nosniff"),
                _h("cache-control", "public, max-age=600" if "cache_auth" in f else "no-store")]
    if "cors_reflect" in f:
        api_resp += [_h("access-control-allow-origin", "https://attacker.test"),
                     _h("access-control-allow-credentials", "true"), _h("vary", "Origin")]
    elif "cors_null" in f:
        api_resp += [_h("access-control-allow-origin", "null"), _h("access-control-allow-credentials", "true")]
    else:
        api_resp += [_h("access-control-allow-origin", base), _h("access-control-allow-credentials", "true"),
                     _h("vary", "Origin")]
    entries.append(_entry(t, "GET", f"https://api.{host}/v1/me", api_req, 200, api_resp, "application/json", "xhr",
                          310))
    t += timedelta(seconds=2)
    entries.append(_entry(t, "GET", f"{base}/account", [ua, cookie], 200, doc_headers(n2, False), "text/html",
                          "document", 6144))
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "csp-lab-generator", "version": "0.1.0"},
            "pages": [{"startedDateTime": t0.isoformat().replace("+00:00", "Z"), "id": "page_1", "title": base,
                       "pageTimings": {"onContentLoad": 300, "onLoad": 500}}],
            "entries": entries,
            "_synthetic": "Generated by csp-lab. Fake site, fake values, seeded faults.",
        }
    }


def generate_sites(seed: int, count: int = 40, hardened_share: float = 0.25) -> list[SiteSpec]:
    rng = random.Random(seed)
    sites = []
    for i in range(count):
        host = f"{NAMES[i % len(NAMES)]}{i // len(NAMES) or ''}.s{seed}.{DOMAINS[i % len(DOMAINS)]}"
        hardened = rng.random() < hardened_share
        faults = [] if hardened else pick_faults(rng, rng.randint(1, 4))
        sites.append(SiteSpec(host, faults))
    return sites


def generate(seed: int, out_dir: Path, count: int = 40) -> list[dict]:
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed * 7919)
    labels = []
    for i, site in enumerate(generate_sites(seed, count)):
        har = build_har(site, rng, BASE_TIME + timedelta(minutes=i))
        name = f"site{i:02d}.har"
        (out_dir / name).write_text(json.dumps(har, indent=1), encoding="utf-8")
        labels.append({"file": name, "host": site.host, "faults": site.faults, "expected": sorted(site.expected)})
    (out_dir / "labels.json").write_text(json.dumps({"seed": seed, "sites": labels}, indent=1), encoding="utf-8")
    return labels
