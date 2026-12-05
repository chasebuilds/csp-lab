"""Decide whether a resource request or inline behavior is allowed by a CSP list.

Implements these algorithms from the W3C CSP3 Editor's Draft (cited by name, since
section numbers move between drafts):
  Get the effective directive for request; Get the effective directive for inline checks;
  Get fetch directive fallback list; Should fetch directive execute;
  Script directives pre-request check (nonce, integrity, 'strict-dynamic');
  Does url match source list / expression in origin with redirect count;
  scheme-part, host-part, port-part and path-part matching;
  Does a source list allow all inline behavior for type;
  Does element match source list for type and source;
  EnsureCSPDoesNotBlockStringCompilation (eval uses script-src, then default-src).
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field

from .csp import CSPList, Policy, SourceExpression, classify_source
from .urls import DEFAULT_PORTS, Origin, Url, is_domain, parse_origin, parse_url, percent_decode, same_origin

# Request destinations accepted by the evaluator, mapped per 'Get the effective directive for request'.
DESTINATION_DIRECTIVE = {
    "": "connect-src", "fetch": "connect-src", "xhr": "connect-src", "connect": "connect-src",
    "manifest": "manifest-src",
    "object": "object-src", "embed": "object-src",
    "frame": "frame-src", "iframe": "frame-src",
    "audio": "media-src", "track": "media-src", "video": "media-src",
    "font": "font-src",
    "image": "img-src", "img": "img-src",
    "style": "style-src-elem",
    "script": "script-src-elem", "xslt": "script-src-elem", "audioworklet": "script-src-elem",
    "paintworklet": "script-src-elem",
    "serviceworker": "worker-src", "sharedworker": "worker-src", "worker": "worker-src",
    "json": "connect-src", "text": "connect-src", "webidentity": "connect-src",
}
# Fetch's script-like destinations.
SCRIPT_LIKE = {"script", "audioworklet", "paintworklet", "serviceworker", "sharedworker", "worker"}
ALIASES = {"xhr": "", "fetch": "", "connect": "", "img": "image"}

# Inline check types per 'Get the effective directive for inline checks'.
INLINE_TYPES = {
    "inline-script": ("script", "script-src-elem"),
    "script-attr": ("script attribute", "script-src-attr"),
    "navigation": ("navigation", "script-src-elem"),
    "inline-style": ("style", "style-src-elem"),
    "style-attr": ("style attribute", "style-src-attr"),
}
# Non-fetch directives with no fallback.
NO_FALLBACK = {"frame-ancestor": "frame-ancestors", "form": "form-action", "base": "base-uri"}

FALLBACK = {
    "script-src-elem": ["script-src-elem", "script-src", "default-src"],
    "script-src-attr": ["script-src-attr", "script-src", "default-src"],
    "style-src-elem": ["style-src-elem", "style-src", "default-src"],
    "style-src-attr": ["style-src-attr", "style-src", "default-src"],
    "worker-src": ["worker-src", "child-src", "script-src", "default-src"],
    "connect-src": ["connect-src", "default-src"],
    "manifest-src": ["manifest-src", "default-src"],
    "object-src": ["object-src", "default-src"],
    "frame-src": ["frame-src", "child-src", "default-src"],
    "media-src": ["media-src", "default-src"],
    "font-src": ["font-src", "default-src"],
    "img-src": ["img-src", "default-src"],
}

REQUEST_KINDS = sorted(
    set(DESTINATION_DIRECTIVE) - set(ALIASES) - {""} | set(INLINE_TYPES) | set(NO_FALLBACK) | {"eval", "prefetch"}
)


def fallback_list(name: str) -> list[str]:
    """Get fetch directive fallback list."""
    return list(FALLBACK.get(name, []))


@dataclass
class Request:
    kind: str  # destination, inline type, eval, prefetch, frame-ancestor, form, base
    url: str | None = None
    nonce: str = ""
    integrity: str = ""  # SRI metadata, e.g. "sha384-abc sha256-def"
    source: str | None = None  # inline source text, hashed per "Does element match source list"
    hash: str | None = None  # precomputed hash expression, e.g. "sha256-..."
    parser_inserted: bool = True
    redirect_count: int = 0


@dataclass
class PolicyDecision:
    policy_index: int
    disposition: str
    directive: str | None
    allowed: bool
    steps: list[str] = field(default_factory=list)


@dataclass
class Decision:
    allowed: bool
    effective_directive: str | None
    per_policy: list[PolicyDecision]
    reported: bool = False  # a report-only policy would report a violation

    @property
    def verdict(self) -> str:
        if not self.allowed:
            return "blocked"
        return "allowed (report-only violation)" if self.reported else "allowed"

    def explain(self) -> list[str]:
        lines = [f"Effective directive: {self.effective_directive or 'n/a'}"]
        for pd in self.per_policy:
            word = "allows" if pd.allowed else "blocks"
            tag = "enforced" if pd.disposition == "enforce" else "report-only"
            lines.append(f"Policy #{pd.policy_index + 1} ({tag}) {word} via {pd.directive or 'no directive'}:")
            lines.extend(f"  - {s}" for s in pd.steps)
        if not self.per_policy:
            lines.append("No policies: everything is allowed.")
        lines.append(
            "Result: " + self.verdict + (" (every enforced policy must allow)" if self.per_policy else "")
        )
        return lines


# ---------------------------------------------------------------- URL matching


def scheme_part_match(a: str, b: str) -> bool:
    """scheme-part matching (asymmetric, allows secure upgrades)."""
    a, b = a.lower(), b.lower()
    return (
        a == b
        or (a == "http" and b == "https")
        or (a == "ws" and b in ("wss", "http", "https"))
        or (a == "wss" and b == "https")
    )


def host_part_match(pattern: str, host: str | None) -> bool:
    """host-part matching."""
    if not is_domain(host):
        return False
    assert host is not None
    if pattern == "*":
        return True
    if pattern.startswith("*."):
        return host.lower().endswith(pattern[1:].lower())
    return pattern.lower().rstrip(".") == host.lower()


def port_part_match(port: str | None, url: Url) -> bool:
    """port-part matching."""
    if port == "*":
        return True
    normalized = None if port is None else int(port)
    if normalized == url.port:
        return True
    return url.port is None and normalized == DEFAULT_PORTS.get(url.scheme)


def path_part_match(path_a: str, path_b: str) -> bool:
    """path-part matching. A trailing '/' makes it a prefix match."""
    if path_a == "":
        return True
    if path_a == "/" and path_b == "":
        return True
    exact = not path_a.endswith("/")
    list_a, list_b = path_a.split("/"), path_b.split("/")
    if len(list_a) > len(list_b):
        return False
    if exact and len(list_a) != len(list_b):
        return False
    if not exact:
        list_a = list_a[:-1]
    return all(percent_decode(a) == percent_decode(b) for a, b in zip(list_a, list_b, strict=False))


def url_matches_expression(url: Url, expr: SourceExpression, origin: Origin, redirect_count: int = 0) -> tuple[
    bool, str
]:
    """Does url match expression in origin with redirect count. Returns (match, reason)."""
    if expr.kind == "star":
        if url.scheme in ("http", "https"):
            return True, "'*' matches any HTTP(S) URL"
        if url.scheme == origin.scheme:
            return True, f"'*' matches the protected resource's own scheme {url.scheme}:"
        return False, f"'*' does not cover the {url.scheme}: scheme; it must be listed explicitly"
    if expr.kind in ("scheme", "host"):
        if expr.scheme and not scheme_part_match(expr.scheme, url.scheme):
            return False, f"scheme {expr.scheme} does not match {url.scheme}"
        if expr.kind == "scheme":
            return True, f"scheme-source {expr.raw} matches {url.scheme}:"
    if expr.kind == "host":
        if url.host is None:
            return False, "URL has no host"
        if not expr.scheme and not scheme_part_match(origin.scheme, url.scheme):
            return False, f"schemeless host-source needs the page scheme {origin.scheme} to match {url.scheme}"
        assert expr.host is not None
        if not host_part_match(expr.host, url.host):
            if not is_domain(url.host):
                return False, f"{url.host} is an IP address, which host-sources never match"
            return False, f"host {expr.host} does not match {url.host}"
        if not port_part_match(expr.port, url):
            return False, f"port {expr.port or 'default'} does not match {url.effective_port}"
        if expr.path and redirect_count == 0 and not path_part_match(expr.path, url.path):
            return False, f"path {expr.path} does not match {url.path}" + (
                "" if expr.path.endswith("/") else " (no trailing '/', so it must match exactly)"
            )
        note = " (path ignored after a redirect)" if expr.path and redirect_count else ""
        return True, f"host-source {expr.raw} matches{note}"
    if expr.kind == "keyword" and expr.value == "'self'":
        if url.scheme == "blob":
            return False, "'self' never matches blob: URLs"
        u_origin = url.origin
        if u_origin is not None and same_origin(origin, u_origin):
            return True, f"'self' matches: same origin {origin.serialize()}"
        if (
            u_origin is not None
            and origin.host == url.host
            and (origin.port == url.effective_port or (_is_default(origin) and url.port is None))
            and (url.scheme in ("https", "wss") or (origin.scheme == "http" and url.scheme in ("http", "ws")))
        ):
            return True, f"'self' matches via secure scheme upgrade {origin.scheme} -> {url.scheme}"
        return False, f"'self' ({origin.serialize()}) does not match {url.scheme}://{url.host}"
    return False, f"{expr.raw} is not a URL-matching expression"


def _is_default(origin: Origin) -> bool:
    return origin.port == DEFAULT_PORTS.get(origin.scheme)


def url_matches_source_list(url: Url, values: list[str], origin: Origin, redirect_count: int = 0) -> tuple[
    bool, list[str]
]:
    """Does url match source list in origin with redirect count."""
    if not values:
        return False, ["empty source list matches nothing (same as 'none')"]
    if len(values) == 1 and values[0].lower() == "'none'":
        return False, ["'none' matches nothing"]
    reasons = []
    for raw in values:
        expr = classify_source(raw)
        if expr.kind in ("nonce", "hash") or (expr.kind == "keyword" and expr.value != "'self'"):
            continue
        ok, why = url_matches_expression(url, expr, origin, redirect_count)
        if ok:
            return True, [why]
        reasons.append(why)
    return False, reasons or ["no URL-matching expression in the list"]


# ---------------------------------------------------------------- nonces, hashes, inline


def nonce_matches(nonce: str, values: list[str]) -> bool:
    """Does nonce match source list."""
    if not nonce:
        return False
    return any(e.kind == "nonce" and e.value == nonce for e in map(classify_source, values))


def integrity_matches(integrity: str, values: list[str]) -> bool:
    """Does integrity metadata match source list (non-empty subset of listed hashes)."""
    exprs = [e for e in map(classify_source, values) if e.kind == "hash"]
    if not exprs:
        return False
    sources = []
    for item in integrity.split():
        alg, _, val = item.partition("-")
        val = val.split("?", 1)[0]
        if alg.lower() in ("sha256", "sha384", "sha512") and val:
            sources.append((alg.lower(), val))
    if not sources:
        return False
    return all(any(e.algorithm == alg and e.value == val for e in exprs) for alg, val in sources)


def hash_source(source: str, algorithm: str = "sha256") -> str:
    digest = hashlib.new(algorithm, source.encode("utf-8")).digest()
    return f"{algorithm}-{base64.b64encode(digest).decode()}"


def allows_all_inline(values: list[str], type_: str) -> tuple[bool, str]:
    """Does a source list allow all inline behavior for type."""
    allow = False
    for e in map(classify_source, values):
        if e.kind in ("nonce", "hash"):
            return False, f"{e.raw} is present, so 'unsafe-inline' is ignored"
        if type_ in ("script", "script attribute", "navigation") and e.value == "'strict-dynamic'":
            return False, "'strict-dynamic' is present, so 'unsafe-inline' is ignored for scripts"
        if e.value == "'unsafe-inline'":
            allow = True
    return (True, "'unsafe-inline' allows all inline behavior") if allow else (False, "no 'unsafe-inline'")


def element_matches(values: list[str], type_: str, req: Request) -> tuple[bool, list[str]]:
    """Does element match source list for type and source (element assumed nonceable)."""
    steps = []
    ok, why = allows_all_inline(values, type_)
    steps.append(why)
    if ok:
        return True, steps
    if type_ in ("script", "style") and req.nonce:
        if nonce_matches(req.nonce, values):
            steps.append(f"nonce {req.nonce!r} matches a nonce-source")
            return True, steps
        steps.append(f"nonce {req.nonce!r} matches no nonce-source")
    elif req.nonce:
        steps.append("nonces apply only to <script> and <style> elements, not attributes or javascript: URLs")
    unsafe_hashes = any(v.lower() == "'unsafe-hashes'" for v in values)
    if type_ in ("script", "style") or unsafe_hashes:
        if type_ == "script" and not req.parser_inserted and any(v.lower() == "'strict-dynamic'" for v in values):
            steps.append("'strict-dynamic' allows a script element that is not parser-inserted")
            return True, steps
        candidates = set()
        if req.hash:
            candidates.add(_normalize_hash(req.hash))
        if req.source is not None:
            for alg in ("sha256", "sha384", "sha512"):
                candidates.add(hash_source(req.source, alg))
        for e in map(classify_source, values):
            if e.kind == "hash":
                expected = f"{e.algorithm}-{(e.value or '').replace('-', '+').replace('_', '/')}"
                if expected in candidates:
                    steps.append(f"hash {e.raw} matches the inline content")
                    return True, steps
        if candidates:
            steps.append("no hash-source matches the inline content")
        else:
            steps.append("no inline source or hash given to compare against hash-sources")
    else:
        steps.append("hashes apply to attributes and javascript: URLs only with 'unsafe-hashes'")
    return False, steps


def _normalize_hash(h: str) -> str:
    h = h.strip().strip("'")
    alg, _, val = h.partition("-")
    return f"{alg.lower()}-{val.replace('-', '+').replace('_', '/')}"


# ---------------------------------------------------------------- per-policy checks


def effective_directive(req: Request) -> str | None:
    kind = req.kind.lower()
    if kind == "prefetch":
        return "default-src"
    if kind in INLINE_TYPES:
        return INLINE_TYPES[kind][1]
    if kind in NO_FALLBACK:
        return NO_FALLBACK[kind]
    if kind == "eval":
        return "script-src"
    if kind in DESTINATION_DIRECTIVE:
        return DESTINATION_DIRECTIVE[kind]
    raise ValueError(f"unknown request kind {req.kind!r}; choose from: {', '.join(REQUEST_KINDS)}")


def _destination(req: Request) -> str:
    kind = req.kind.lower()
    return ALIASES.get(kind, kind)


def check_policy(policy: Policy, req: Request, origin: Origin, index: int = 0) -> PolicyDecision:
    name = effective_directive(req)
    kind = req.kind.lower()
    steps: list[str] = []

    def done(allowed: bool, directive: str | None) -> PolicyDecision:
        return PolicyDecision(index, policy.disposition, directive, allowed, steps)

    if kind == "eval":
        d = policy.get("script-src") or policy.get("default-src")
        if d is None:
            steps.append("no script-src or default-src: eval is not restricted")
            return done(True, None)
        steps.append(f"eval checks {d.name} (string compilation uses script-src, then default-src)")
        if d.has_keyword("'unsafe-eval'"):
            steps.append("'unsafe-eval' is present")
            return done(True, d.name)
        steps.append("'unsafe-eval' is absent")
        return done(False, d.name)

    if kind in NO_FALLBACK:
        d = policy.get(name or "")
        if d is None:
            steps.append(f"no {name} directive and it has no fallback: allowed")
            return done(True, None)
        url = parse_url(req.url or "")
        ok, reasons = url_matches_source_list(url, d.value, origin, req.redirect_count)
        steps.extend(reasons)
        return done(ok, d.name)

    if kind == "prefetch":
        d = policy.get("default-src")
        if d is None:
            steps.append("prefetch uses default-src only, which is absent")
            return done(True, None)
        url = parse_url(req.url or "")
        ok, reasons = url_matches_source_list(url, d.value, origin, req.redirect_count)
        steps.extend(reasons)
        return done(ok, d.name)

    assert name is not None
    chain = fallback_list(name)
    found = next((policy.get(n) for n in chain if n in policy), None)
    steps.append(f"fallback list {' -> '.join(chain)}")
    if found is None:
        steps.append("none of them is present: allowed")
        return done(True, None)
    steps.append(f"first present: {found.name}")
    values = found.value
    # default-src runs the effective directive's own algorithm with its value (default-src pre-request check);
    # any other directive runs its own algorithm.
    algo = name if found.name == "default-src" else found.name

    if kind in INLINE_TYPES:
        type_ = INLINE_TYPES[kind][0]
        ok, more = element_matches(values, type_, req)
        steps.extend(more)
        return done(ok, found.name)

    url = parse_url(req.url or "")
    dest = _destination(req)
    if algo in ("script-src", "script-src-elem"):
        if dest not in SCRIPT_LIKE:
            steps.append(f"destination {dest!r} is not script-like, so the script checks pass it")
            return done(True, found.name)
        if nonce_matches(req.nonce, values):
            steps.append(f"nonce {req.nonce!r} matches a nonce-source")
            return done(True, found.name)
        if req.nonce:
            steps.append(f"nonce {req.nonce!r} matches no nonce-source")
        if req.integrity and integrity_matches(req.integrity, values):
            steps.append("integrity metadata is a subset of the listed hash-sources")
            return done(True, found.name)
        if any(v.lower() == "'strict-dynamic'" for v in values):
            if req.parser_inserted:
                steps.append("'strict-dynamic': parser-inserted script without a matching nonce or hash is "
                             "blocked; host, scheme, 'self' and 'unsafe-inline' are ignored")
                return done(False, found.name)
            steps.append("'strict-dynamic': script inserted by trusted script (not parser-inserted) is allowed")
            return done(True, found.name)
        ok, reasons = url_matches_source_list(url, values, origin, req.redirect_count)
        steps.extend(reasons)
        return done(ok, found.name)
    if algo in ("style-src", "style-src-elem") and nonce_matches(req.nonce, values):
        steps.append(f"nonce {req.nonce!r} matches a nonce-source")
        return done(True, found.name)
    ok, reasons = url_matches_source_list(url, values, origin, req.redirect_count)
    steps.extend(reasons)
    return done(ok, found.name)


def evaluate(csp: CSPList, req: Request, self_origin: str | Origin) -> Decision:
    origin = self_origin if isinstance(self_origin, Origin) else parse_origin(self_origin)
    name = effective_directive(req)
    per = [check_policy(p, req, origin, i) for i, p in enumerate(csp.policies)]
    allowed = all(pd.allowed for pd in per if pd.disposition == "enforce")
    reported = any(not pd.allowed for pd in per if pd.disposition == "report")
    return Decision(allowed, name, per, reported)
