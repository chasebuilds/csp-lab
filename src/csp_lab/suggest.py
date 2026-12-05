"""Suggest a strict nonce-based policy from the resources a HAR shows a page loading.

The script-src shape follows the "Strict CSP" section of CSP3 (nonce plus 'strict-dynamic',
with `https:` and 'unsafe-inline' kept only as fallbacks that CSP3 browsers ignore).
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from .inputs import Exchange
from .urls import parse_url

TYPE_BY_RESOURCE = {
    "script": "script", "stylesheet": "style", "image": "img", "font": "font", "xhr": "connect",
    "fetch": "connect", "websocket": "connect", "eventsource": "connect", "media": "media",
    "manifest": "manifest", "iframe": "frame", "subdocument": "frame",
}
DIRECTIVE = {"style": "style-src", "img": "img-src", "font": "font-src", "connect": "connect-src",
             "media": "media-src", "manifest": "manifest-src", "frame": "frame-src"}


def classify(ex: Exchange) -> str | None:
    rt = ex.resource_type.lower()
    if rt in TYPE_BY_RESOURCE:
        return TYPE_BY_RESOURCE[rt]
    ct = ex.content_type
    if "javascript" in ct or ct == "text/ecmascript":
        return "script"
    if ct == "text/css":
        return "style"
    if ct.startswith("image/"):
        return "img"
    if ct.startswith("font/") or "woff" in ct:
        return "font"
    if ct in ("application/json", "text/event-stream") or ct.endswith("+json"):
        return "connect"
    if ct.startswith(("audio/", "video/")):
        return "media"
    return None


@dataclass
class Suggestion:
    self_origin: str
    policy: str
    observed: dict[str, list[str]] = field(default_factory=dict)
    scripts_needing_nonce: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return vars(self).copy()


def suggest_policy(exchanges: list[Exchange]) -> Suggestion:
    docs = [ex for ex in exchanges if ex.is_document]
    if not docs:
        raise ValueError("no HTML document in the input; cannot tell which page the resources belong to")
    page = parse_url(docs[0].url)
    origin = page.origin
    if origin is None:
        raise ValueError("first document has no http(s) origin")
    me = origin.serialize()
    seen: dict[str, set[str]] = defaultdict(set)
    scripts = []
    for ex in exchanges:
        if ex is docs[0]:
            continue
        if ex.is_document:
            kind = "frame" if ex.resource_type.lower() in ("iframe", "subdocument") else None
        else:
            kind = classify(ex)
        if kind is None:
            continue
        try:
            u = parse_url(ex.url)
        except ValueError:
            continue
        if u.scheme in ("data", "blob"):
            seen[kind].add(f"{u.scheme}:")
            continue
        o = u.origin
        if o is None:
            continue
        seen[kind].add("'self'" if o.serialize() == me else o.serialize())
        if kind == "script":
            scripts.append(ex.url)

    def srcs(kind: str) -> str:
        vals = sorted(seen.get(kind, set()), key=lambda v: (v != "'self'", v))
        return " ".join(vals) if vals else "'none'"

    parts = [
        "default-src 'self'",
        "script-src 'nonce-{RANDOM}' 'strict-dynamic' https: 'unsafe-inline'",
        "object-src 'none'",
        "base-uri 'none'",
        "frame-ancestors 'self'",
        "form-action 'self'",
    ]
    for kind, directive in DIRECTIVE.items():
        if kind == "style":
            parts.append(f"style-src 'nonce-{{RANDOM}}' {srcs('style')}".replace(" 'none'", ""))
        elif seen.get(kind):
            parts.append(f"{directive} {srcs(kind)}")
    notes = [
        "Replace {RANDOM} with a fresh value of at least 128 bits for every response (CSP3 Nonce Reuse).",
        "Add nonce=\"{RANDOM}\" to every <script> and <style> element the server emits.",
        "`https:` and 'unsafe-inline' are fallbacks for browsers without 'strict-dynamic' or nonce support; "
        "CSP3 browsers ignore them because a nonce and 'strict-dynamic' are present.",
        "Deploy as Content-Security-Policy-Report-Only first and watch reports before enforcing.",
    ]
    return Suggestion(me, "; ".join(parts), {k: sorted(v) for k, v in sorted(seen.items())},
                      sorted(set(scripts)), notes)
