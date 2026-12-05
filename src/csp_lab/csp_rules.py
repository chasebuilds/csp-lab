"""CSP weakness rules."""

from __future__ import annotations

import base64
import binascii
import json
from collections import defaultdict
from functools import cache
from importlib import resources

from .csp import CSP3_DIRECTIVES, OBSOLETE, OTHER_KNOWN, CSPList, Policy, classify_source
from .evaluate import fallback_list
from .findings import Finding
from .inputs import Exchange

SCRIPT_WILDCARD_SCHEMES = {"http", "https", "data", "blob", "filesystem"}
INTERSECTION_RULES = {
    "CSP-OBJECT-SRC", "CSP-BASE-URI", "CSP-UNSAFE-INLINE", "CSP-UNSAFE-EVAL", "CSP-WILDCARD-SCRIPT",
    "CSP-BROAD-HOST", "CSP-RISKY-HOST",
}


@cache
def risky_hosts() -> list[dict]:
    text = resources.files("csp_lab").joinpath("data/risky_script_hosts.json").read_text(encoding="utf-8")
    return json.loads(text)["hosts"]


def effective(policy: Policy, name: str) -> list[str] | None:
    for n in fallback_list(name) or [name]:
        d = policy.get(n)
        if d is not None:
            return d.value
    return None


def _lower(values: list[str]) -> set[str]:
    return {v.lower() for v in values}


def strict_dynamic_active(values: list[str]) -> bool:
    """'strict-dynamic' plus a nonce or hash: CSP3 browsers ignore host and scheme sources."""
    kinds = {classify_source(v).kind for v in values}
    return "'strict-dynamic'" in _lower(values) and bool(kinds & {"nonce", "hash"})


def script_lists(policy: Policy) -> list[tuple[str, list[str]]]:
    """Directives that govern script loading, deduplicated by the directive actually used."""
    out, seen = [], set()
    for name in ("script-src-elem", "worker-src"):
        for n in fallback_list(name):
            d = policy.get(n)
            if d is not None:
                if n not in seen:
                    seen.add(n)
                    out.append((n, d.value))
                break
    return out


def host_matches_pattern(host: str, pattern: str) -> bool:
    host, pattern = host.lower(), pattern.lower()
    if pattern.startswith("*."):
        return host.endswith(pattern[1:]) or host == pattern[2:]
    return host == pattern


def check_policy(policy: Policy, url: str) -> list[tuple[str, str]]:
    """Rules that look at one policy. Returns (rule_id, evidence)."""
    out: list[tuple[str, str]] = []
    tag = "report-only policy: " if policy.disposition == "report" else ""

    obj = effective(policy, "object-src")
    if obj is None or [v.lower() for v in obj] != ["'none'"]:
        src = "object-src" if "object-src" in policy else "default-src" if obj is not None else None
        out.append(("CSP-OBJECT-SRC", tag + (f"effective {src}: {' '.join(obj)}" if src and obj is not None
                                              else "no object-src and no default-src")))
    if "base-uri" not in policy:
        out.append(("CSP-BASE-URI", tag + "no base-uri directive"))

    script_elem = effective(policy, "script-src-elem")
    if script_elem is not None:
        low = _lower(script_elem)
        kinds = {classify_source(v).kind for v in script_elem}
        if "'unsafe-inline'" in low and not (kinds & {"nonce", "hash"}) and "'strict-dynamic'" not in low:
            out.append(("CSP-UNSAFE-INLINE", tag + "script: " + " ".join(script_elem)))
    attr = effective(policy, "script-src-attr")
    if attr is not None and attr is not script_elem:
        low = _lower(attr)
        kinds = {classify_source(v).kind for v in attr}
        if "'unsafe-inline'" in low and not (kinds & {"nonce", "hash"}) and "'strict-dynamic'" not in low:
            out.append(("CSP-UNSAFE-INLINE", tag + "script-src-attr: " + " ".join(attr)))

    eval_list = (policy.get("script-src") or policy.get("default-src"))
    if eval_list is not None and eval_list.has_keyword("'unsafe-eval'"):
        out.append(("CSP-UNSAFE-EVAL", tag + f"{eval_list.name} has 'unsafe-eval'"))

    for name, values in script_lists(policy):
        if strict_dynamic_active(values):
            continue  # host and scheme sources are ignored by CSP3 browsers
        for v in values:
            e = classify_source(v)
            if e.kind == "star" or (e.kind == "scheme" and e.scheme in SCRIPT_WILDCARD_SCHEMES):
                out.append(("CSP-WILDCARD-SCRIPT", tag + f"{name} allows {v}"))
            elif e.kind == "host" and e.host:
                if e.host == "*" or (e.host.startswith("*.") and "." not in e.host[2:].rstrip(".")):
                    out.append(("CSP-BROAD-HOST", tag + f"{name} allows {v}"))
                else:
                    for item in risky_hosts():
                        pat = item["pattern"]
                        host = e.host[2:] if e.host.startswith("*.") else e.host
                        if host_matches_pattern(host, pat) or (
                            e.host.startswith("*.") and host_matches_pattern(pat.lstrip("*."), e.host)
                        ):
                            out.append(("CSP-RISKY-HOST", tag + f"{name} allows {v}: {item['reason']}"))
                            break

    for name in policy.directives:
        if name in OBSOLETE:
            out.append(("CSP-DEPRECATED", tag + f"{name}: {OBSOLETE[name]}"))
        elif name not in CSP3_DIRECTIVES and name not in OTHER_KNOWN:
            out.append(("CSP-UNKNOWN-DIRECTIVE", tag + f"unknown directive {name!r}"))
    if "report-uri" in policy and "report-to" not in policy:
        out.append(("CSP-DEPRECATED", tag + "report-uri without report-to (report-uri is deprecated in CSP3)"))
    for dup in policy.duplicates:
        out.append(("CSP-DUPLICATE", tag + f"second {dup} ignored; the first one wins"))
    for d in policy.directives.values():
        if d.name in ("sandbox", "report-uri", "report-to", "webrtc", "require-trusted-types-for",
                      "trusted-types", "upgrade-insecure-requests", "block-all-mixed-content") or \
                d.name not in CSP3_DIRECTIVES:
            continue
        for v in d.value:
            e = classify_source(v)
            if e.kind == "invalid":
                out.append(("CSP-INVALID-SOURCE", tag + f"{d.name}: {v!r}"))
            elif e.kind == "nonce" and e.value and _nonce_bits(e.value) < 128:
                out.append(("CSP-NONCE-WEAK", tag + f"{d.name}: nonce {e.value!r} is about "
                                                    f"{_nonce_bits(e.value)} bits"))
    return out


def _nonce_bits(value: str) -> int:
    try:
        raw = base64.b64decode(value.replace("-", "+").replace("_", "/") + "=" * (-len(value) % 4))
        return len(raw) * 8
    except (binascii.Error, ValueError):
        return len(value) * 6


def check_response(ex: Exchange, csp: CSPList) -> list[Finding]:
    findings: list[Finding] = []

    def add(rule: str, evidence: str) -> None:
        findings.append(Finding(rule, ex.url, evidence, ex.source, ex.index))

    if ex.is_document:
        if not csp.enforced:
            if csp.report_only:
                add("CSP-REPORT-ONLY", "only Content-Security-Policy-Report-Only is present")
            else:
                add("CSP-MISSING", "no Content-Security-Policy header")
        fa = [p for p in csp.enforced if "frame-ancestors" in p]
        xfo = (ex.header("x-frame-options") or "").strip().lower()
        if not fa:
            if xfo in ("deny", "sameorigin"):
                add("CSP-XFO-ONLY", f"X-Frame-Options: {xfo.upper()}")
            else:
                add("CSP-FRAMING", "no enforced frame-ancestors" + (f"; X-Frame-Options {xfo!r} is invalid"
                                                                      if xfo else " and no X-Frame-Options"))
    if ex.is_document:
        # Judge the enforced policies; fall back to report-only ones when nothing is enforced,
        # since those are the candidate policy the site is testing.
        group = csp.enforced or csp.report_only
        results = [check_policy(p, ex.url) for p in group]
        for i, res in enumerate(results):
            label = f"policy #{i + 1}: " if len(group) > 1 else ""
            for rule, evidence in res:
                # Several policies are all enforced, so a weakness only counts when every
                # policy has it (CSP3 "The effect of multiple policies").
                if rule in INTERSECTION_RULES and not all(any(r == rule for r, _ in o) for o in results):
                    continue
                add(rule, label + evidence)
    return findings


def nonce_reuse(responses: list[tuple[Exchange, CSPList]]) -> list[Finding]:
    seen: dict[str, list[Exchange]] = defaultdict(list)
    for ex, csp in responses:
        nonces = {
            classify_source(v).value
            for p in csp.policies
            for d in p.directives.values()
            for v in d.value
            if classify_source(v).kind == "nonce"
        }
        for n in nonces:
            if n:
                seen[n].append(ex)
    out = []
    for nonce, exs in seen.items():
        if len(exs) > 1:
            for ex in exs:
                out.append(Finding("CSP-NONCE-REUSE", ex.url, f"nonce {nonce!r} appears in {len(exs)} responses",
                                   ex.source, ex.index))
    return out
