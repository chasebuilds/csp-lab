"""Checks for security headers other than CSP."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .findings import Finding
from .inputs import Exchange
from .sf import SFError, Token, parse_dictionary
from .urls import parse_url

HSTS_PRELOAD_MIN = 31536000  # hstspreload.org submission requirement: at least one year
POWERFUL_FEATURES = {
    "camera", "microphone", "geolocation", "payment", "usb", "serial", "hid", "bluetooth",
    "display-capture", "screen-wake-lock", "midi", "clipboard-read", "publickey-credentials-get",
}
REFERRER_VALUES = {
    "no-referrer", "no-referrer-when-downgrade", "same-origin", "origin", "strict-origin",
    "origin-when-cross-origin", "strict-origin-when-cross-origin", "unsafe-url",
}
SESSION_NAME = re.compile(r"sess|sid|auth|token|jwt|login|remember", re.IGNORECASE)


@dataclass
class Hsts:
    max_age: int | None = None
    include_subdomains: bool = False
    preload: bool = False
    errors: list[str] = field(default_factory=list)


def parse_hsts(value: str) -> Hsts:
    h = Hsts()
    seen = set()
    for part in value.split(";"):
        part = part.strip()
        if not part:
            continue
        name, _, val = part.partition("=")
        name = name.strip().lower()
        val = val.strip().strip('"')
        if name in seen:
            h.errors.append(f"duplicate directive {name}")
            continue
        seen.add(name)
        if name == "max-age":
            if val.isdigit():
                h.max_age = int(val)
            else:
                h.errors.append(f"max-age {val!r} is not a number")
        elif name == "includesubdomains":
            h.include_subdomains = True
        elif name == "preload":
            h.preload = True
    if h.max_age is None and not h.errors:
        h.errors.append("no max-age")
    return h


@dataclass
class Cookie:
    name: str
    value: str
    attrs: dict[str, str]

    def has(self, attr: str) -> bool:
        return attr.lower() in self.attrs


def parse_set_cookie(line: str) -> Cookie:
    parts = line.split(";")
    name, _, value = parts[0].partition("=")
    attrs: dict[str, str] = {}
    for p in parts[1:]:
        k, _, v = p.strip().partition("=")
        if k:
            attrs[k.strip().lower()] = v.strip()
    return Cookie(name.strip(), value.strip(), attrs)


def check_cookie(c: Cookie, https: bool) -> list[tuple[str, str]]:
    out = []
    low = c.name.lower()
    samesite = c.attrs.get("samesite", "").lower()
    if low.startswith("__host-"):
        problems = []
        if not c.has("secure"):
            problems.append("no Secure")
        if c.has("domain"):
            problems.append("has Domain")
        if c.attrs.get("path") != "/":
            problems.append("Path is not /")
        if problems:
            out.append(("COOKIE-PREFIX", f"{c.name}: {', '.join(problems)}"))
    elif low.startswith("__secure-") and not c.has("secure"):
        out.append(("COOKIE-PREFIX", f"{c.name}: __Secure- prefix without Secure"))
    if samesite == "none" and not c.has("secure"):
        out.append(("COOKIE-SAMESITE-NONE", f"{c.name}: SameSite=None without Secure"))
    if https and not c.has("secure") and not low.startswith(("__host-", "__secure-")) and samesite != "none":
        out.append(("COOKIE-SECURE", f"{c.name}: no Secure attribute"))
    if SESSION_NAME.search(c.name) and not c.has("httponly"):
        out.append(("COOKIE-HTTPONLY", f"{c.name}: session-like name without HttpOnly"))
    if "samesite" not in c.attrs:
        out.append(("COOKIE-SAMESITE-MISSING", f"{c.name}: no SameSite attribute"))
    return out


def _credentialed(ex: Exchange) -> bool:
    if ex.header("authorization", response=False):
        return True
    cookie = ex.header("cookie", response=False) or ""
    return any(SESSION_NAME.search(part.split("=", 1)[0]) for part in cookie.split(";") if part.strip())


def check_exchange(ex: Exchange) -> list[Finding]:
    out: list[Finding] = []

    def add(rule: str, evidence: str) -> None:
        out.append(Finding(rule, ex.url, evidence, ex.source, ex.index))

    # HSTS: only meaningful on HTTPS; judged on documents to avoid one finding per image.
    hsts_raw = ex.headers_all("strict-transport-security")
    if ex.is_https and ex.is_document:
        if not hsts_raw:
            add("HSTS-MISSING", "no Strict-Transport-Security header")
        else:
            h = parse_hsts(hsts_raw[0])
            if h.errors:
                add("HSTS-INVALID", "; ".join(h.errors))
            elif h.max_age is not None:
                if h.preload and (h.max_age < HSTS_PRELOAD_MIN or not h.include_subdomains):
                    missing = []
                    if h.max_age < HSTS_PRELOAD_MIN:
                        missing.append(f"max-age {h.max_age} < {HSTS_PRELOAD_MIN}")
                    if not h.include_subdomains:
                        missing.append("no includeSubDomains")
                    add("HSTS-PRELOAD", ", ".join(missing))
                elif h.max_age < HSTS_PRELOAD_MIN:
                    add("HSTS-SHORT", f"max-age={h.max_age} (under {HSTS_PRELOAD_MIN})"
                        + ("; max-age=0 tells browsers to forget HSTS" if h.max_age == 0 else ""))

    if 200 <= ex.status < 300 or ex.status == 0:
        xcto = (ex.header("x-content-type-options") or "").strip().lower()
        if xcto != "nosniff":
            add("XCTO-MISSING", f"X-Content-Type-Options: {xcto!r}" if xcto else "header absent")

    if ex.is_document:
        rp = ex.header("referrer-policy")
        if rp is not None:
            tokens = [t.strip().lower() for t in rp.split(",") if t.strip()]
            known = [t for t in tokens if t in REFERRER_VALUES]
            if not known:
                add("REFERRER-INVALID", f"Referrer-Policy: {rp}")
            elif known[-1] in ("unsafe-url", "no-referrer-when-downgrade"):
                add("REFERRER-UNSAFE", f"effective value {known[-1]} (last recognized token wins)")
        pp = ex.header("permissions-policy")
        if pp is not None:
            try:
                d = parse_dictionary(pp)
            except SFError as err:
                add("PP-INVALID", f"{err}")
            else:
                for feature, (val, _params) in d.items():
                    items = val if isinstance(val, list) else [(val, {})]
                    if feature in POWERFUL_FEATURES and any(isinstance(i, Token) and i.value == "*"
                                                            for i, _ in items):
                        add("PP-WILDCARD", f"{feature}=*")
        coop = ex.header("cross-origin-opener-policy")
        if coop is None:
            add("COOP-MISSING", "no Cross-Origin-Opener-Policy")
        elif coop.split(";")[0].strip().lower() not in (
            "same-origin", "same-origin-allow-popups", "unsafe-none", "noopener-allow-popups"
        ):
            add("COOP-INVALID", coop)
        coep = ex.header("cross-origin-embedder-policy")
        if coep is not None and coep.split(";")[0].strip().lower() not in (
            "require-corp", "credentialless", "unsafe-none"
        ):
            add("COEP-INVALID", coep)
    corp = ex.header("cross-origin-resource-policy")
    if corp is not None and corp.strip().lower() not in ("same-origin", "same-site", "cross-origin"):
        add("CORP-INVALID", corp)

    acao = ex.header("access-control-allow-origin")
    if acao is not None:
        acao = acao.strip()
        creds = (ex.header("access-control-allow-credentials") or "").strip().lower() == "true"
        req_origin = (ex.header("origin", response=False) or "").strip()
        if acao.lower() == "null":
            add("CORS-NULL", "Access-Control-Allow-Origin: null" + (" with credentials" if creds else ""))
        elif acao == "*" and creds:
            add("CORS-WILDCARD-CREDS", "ACAO * with Access-Control-Allow-Credentials: true")
        elif creds and req_origin and acao == req_origin and not _same_site_origin(req_origin, ex.url):
            add("CORS-REFLECT", f"request Origin {req_origin} echoed with credentials")

    for line in ex.headers_all("set-cookie"):
        for line_part in line.split("\n"):
            if line_part.strip():
                for rule, ev in check_cookie(parse_set_cookie(line_part), ex.is_https):
                    add(rule, ev)

    if _credentialed(ex) and 200 <= ex.status < 300:
        cc = (ex.header("cache-control") or "").lower()
        if "no-store" not in cc and "private" not in cc:
            add("CACHE-AUTH", f"Cache-Control: {cc or 'absent'} on a credentialed request")
    return out


def _registrable(host: str) -> str:
    """Last two labels. A real public-suffix list is out of scope (stdlib only)."""
    return ".".join(host.split(".")[-2:])


def _same_site_origin(origin: str, url: str) -> bool:
    try:
        a, b = parse_url(origin), parse_url(url)
    except ValueError:
        return False
    if not a.host or not b.host:
        return False
    return a.scheme == b.scheme and _registrable(a.host) == _registrable(b.host)
