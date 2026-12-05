"""Content Security Policy Level 3 parsing.

Follows the W3C CSP3 Editor's Draft:
  2.2.1 "Parse a serialized CSP" (split on ';', name = leading non-whitespace,
        ASCII-lowercased, duplicates ignored so the first wins, value split on
        ASCII whitespace, non-ASCII tokens skipped).
  2.2.2 "Parse a response's Content Security Policies" (every comma-separated
        value of every Content-Security-Policy header is its own policy with
        disposition "enforce"; Content-Security-Policy-Report-Only gives
        disposition "report"; policies with an empty directive set are dropped).
  2.3.1 source-expression grammar.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

ASCII_WS = " \t\n\f\r"

KEYWORDS = {
    "'self'", "'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'", "'unsafe-hashes'",
    "'report-sample'", "'unsafe-allow-redirects'", "'wasm-unsafe-eval'", "'trusted-types-eval'",
    "'report-sha256'", "'report-sha384'", "'report-sha512'", "'unsafe-webtransport-hashes'",
}

# Directive registry from CSP3 section "Directive Registry" plus the two directives the
# spec lists as defined elsewhere (upgrade-insecure-requests, block-all-mixed-content)
# and webrtc, which CSP3 defines in "Other Directives".
CSP3_DIRECTIVES = {
    "base-uri", "child-src", "connect-src", "default-src", "font-src", "form-action",
    "frame-ancestors", "frame-src", "img-src", "manifest-src", "media-src", "object-src",
    "report-uri", "report-to", "sandbox", "script-src", "script-src-attr", "script-src-elem",
    "style-src", "style-src-attr", "style-src-elem", "worker-src", "webrtc",
    "upgrade-insecure-requests", "block-all-mixed-content",
}
# Directives from Trusted Types live outside CSP3 but are common and valid.
OTHER_KNOWN = {"require-trusted-types-for", "trusted-types", "fenced-frame-src"}
# Names that appeared in older drafts or CSP2 and are not in the CSP3 registry.
OBSOLETE = {
    "plugin-types": "removed from CSP3; block plugins with object-src 'none'",
    "prefetch-src": "not in the CSP3 directive registry; prefetches use default-src",
    "navigate-to": "dropped from CSP3 drafts; no browser enforces it",
    "referrer": "old CSP draft directive; use the Referrer-Policy header",
    "reflected-xss": "old CSP draft directive; never shipped widely",
    "disown-opener": "old draft directive; use Cross-Origin-Opener-Policy",
    "require-sri-for": "old draft directive; not enforced by current browsers",
}

FETCH_DIRECTIVES = {
    "child-src", "connect-src", "default-src", "font-src", "frame-src", "img-src", "manifest-src",
    "media-src", "object-src", "script-src", "script-src-elem", "script-src-attr", "style-src",
    "style-src-elem", "style-src-attr", "worker-src",
}

_B64 = r"[A-Za-z0-9+/\-_]+={0,2}"
_SCHEME = r"[A-Za-z][A-Za-z0-9+.\-]*"
_HOST = r"\*|(?:\*\.)?[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.?"
RE_NONCE = re.compile(rf"^'nonce-({_B64})'$", re.IGNORECASE)
RE_HASH = re.compile(rf"^'(sha256|sha384|sha512)-({_B64})'$", re.IGNORECASE)
RE_SCHEME_SOURCE = re.compile(rf"^({_SCHEME}):$")
RE_HOST_SOURCE = re.compile(
    rf"^(?:(?P<scheme>{_SCHEME})://)?(?P<host>{_HOST})(?::(?P<port>[0-9]+|\*))?(?P<path>/[^;,]*)?$"
)


@dataclass(frozen=True)
class SourceExpression:
    raw: str
    kind: str  # keyword | nonce | hash | scheme | host | star | none | invalid
    scheme: str | None = None
    host: str | None = None
    port: str | None = None
    path: str | None = None
    value: str | None = None  # nonce value, hash base64 value, or lowercased keyword
    algorithm: str | None = None


def classify_source(raw: str) -> SourceExpression:
    low = raw.lower()
    if raw == "*":
        return SourceExpression(raw, "star")
    if low == "'none'":
        return SourceExpression(raw, "none", value=low)
    if low in KEYWORDS:
        return SourceExpression(raw, "keyword", value=low)
    m = RE_NONCE.match(raw)
    if m:
        return SourceExpression(raw, "nonce", value=m.group(1))
    m = RE_HASH.match(raw)
    if m:
        return SourceExpression(raw, "hash", algorithm=m.group(1).lower(), value=m.group(2))
    m = RE_SCHEME_SOURCE.match(raw)
    if m:
        return SourceExpression(raw, "scheme", scheme=m.group(1).lower())
    m = RE_HOST_SOURCE.match(raw)
    if m:
        return SourceExpression(
            raw,
            "host",
            scheme=m.group("scheme").lower() if m.group("scheme") else None,
            host=m.group("host").lower(),
            port=m.group("port"),
            path=m.group("path") or "",
        )
    return SourceExpression(raw, "invalid")


@dataclass
class Directive:
    name: str
    value: list[str]

    @property
    def sources(self) -> list[SourceExpression]:
        return [classify_source(v) for v in self.value]

    def has_keyword(self, keyword: str) -> bool:
        return any(v.lower() == keyword for v in self.value)

    def serialize(self) -> str:
        return " ".join([self.name, *self.value])


@dataclass
class Policy:
    directives: dict[str, Directive] = field(default_factory=dict)
    disposition: str = "enforce"  # enforce | report
    source: str = "header"  # header | meta | cli
    raw: str = ""
    duplicates: list[str] = field(default_factory=list)
    skipped_non_ascii: int = 0

    def get(self, name: str) -> Directive | None:
        return self.directives.get(name)

    def __contains__(self, name: str) -> bool:
        return name in self.directives

    def serialize(self) -> str:
        return "; ".join(d.serialize() for d in self.directives.values())


def strip_ascii_ws(s: str) -> str:
    return s.strip(ASCII_WS)


def parse_serialized_csp(serialized: str, disposition: str = "enforce", source: str = "header") -> Policy:
    """CSP3 2.2.1 Parse a serialized CSP."""
    policy = Policy(disposition=disposition, source=source, raw=serialized)
    for token in serialized.split(";"):
        token = strip_ascii_ws(token)
        if not token:
            continue
        if not token.isascii():
            policy.skipped_non_ascii += 1
            continue
        i = 0
        while i < len(token) and token[i] not in ASCII_WS:
            i += 1
        name = token[:i].lower()
        if name in policy.directives:
            policy.duplicates.append(name)
            continue
        value = [v for v in re.split(r"[ \t\n\f\r]+", token[i:]) if v]
        policy.directives[name] = Directive(name, value)
    return policy


def split_header_list_values(value: str) -> list[str]:
    """Split a combined header value on commas that are outside double quotes.

    This mirrors Fetch's "get, decode, and split" closely enough for CSP values,
    which do not use double-quoted strings in practice.
    """
    out, cur, quoted = [], [], False
    for ch in value:
        if ch == '"':
            quoted = not quoted
        if ch == "," and not quoted:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    return [strip_ascii_ws(v) for v in out]


@dataclass
class CSPList:
    policies: list[Policy]

    @property
    def enforced(self) -> list[Policy]:
        return [p for p in self.policies if p.disposition == "enforce"]

    @property
    def report_only(self) -> list[Policy]:
        return [p for p in self.policies if p.disposition == "report"]


def parse_response_csp(headers: list[tuple[str, str]]) -> CSPList:
    """CSP3 2.2.2 Parse a response's CSPs: enforced policies first, then report-only ones."""
    policies: list[Policy] = []
    for header, disposition in (
        ("content-security-policy", "enforce"),
        ("content-security-policy-report-only", "report"),
    ):
        for name, value in headers:
            if name.lower() != header:
                continue
            for token in split_header_list_values(value):
                policy = parse_serialized_csp(token, disposition)
                if policy.directives:
                    policies.append(policy)
    return CSPList(policies)


def parse_policy_string(value: str, disposition: str = "enforce") -> CSPList:
    """A policy given on the command line; commas separate policies as in a header."""
    policies = [parse_serialized_csp(t, disposition, source="cli") for t in split_header_list_values(value)]
    return CSPList([p for p in policies if p.directives])
