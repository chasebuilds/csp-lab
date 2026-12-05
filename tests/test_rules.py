from csp_lab.analyze import analyze
from csp_lab.inputs import Exchange

URL = "https://site.example.com/"
GOOD = ("default-src 'self'; script-src 'nonce-q2Xc8VbN0pLk5sT7uY1wZa' 'strict-dynamic' https: 'unsafe-inline'; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'self'")
SAFE_HEADERS = [
    ("strict-transport-security", "max-age=63072000; includeSubDomains; preload"),
    ("x-content-type-options", "nosniff"),
    ("cross-origin-opener-policy", "same-origin"),
]


def doc(policy=None, extra=(), report_only=None, url=URL):
    headers = [("content-type", "text/html"), *SAFE_HEADERS, *extra]
    if policy is not None:
        headers.append(("content-security-policy", policy))
    if report_only is not None:
        headers.append(("content-security-policy-report-only", report_only))
    return Exchange(url=url, response_headers=headers)


def rules(*exchanges):
    return {f.rule_id for f in analyze(list(exchanges)).findings}


def test_hardened_policy_is_clean():
    assert rules(doc(GOOD)) == set()


def test_missing_csp_and_report_only():
    assert {"CSP-MISSING", "CSP-FRAMING"} <= rules(doc())
    r = rules(doc(report_only=GOOD, extra=[("x-frame-options", "DENY")]))
    assert "CSP-REPORT-ONLY" in r and "CSP-XFO-ONLY" in r and "CSP-MISSING" not in r


def test_object_src_and_base_uri():
    r = rules(doc("default-src 'self'; script-src 'nonce-q2Xc8VbN0pLk5sT7uY1wZa'; frame-ancestors 'none'"))
    assert {"CSP-OBJECT-SRC", "CSP-BASE-URI"} <= r
    assert "CSP-OBJECT-SRC" not in rules(doc("default-src 'none'; base-uri 'none'; frame-ancestors 'none'"))


def test_unsafe_inline_only_when_not_cancelled():
    base = "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
    assert "CSP-UNSAFE-INLINE" in rules(doc(base + "script-src 'self' 'unsafe-inline'"))
    assert "CSP-UNSAFE-INLINE" not in rules(doc(base + "script-src 'unsafe-inline' 'nonce-q2Xc8VbN0pLk5sT7uY1wZa'"))
    assert "CSP-UNSAFE-INLINE" in rules(doc(base + "script-src 'self'; script-src-attr 'unsafe-inline'"))


def test_wildcards_suppressed_by_strict_dynamic_with_nonce():
    base = "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
    assert "CSP-WILDCARD-SCRIPT" in rules(doc(base + "script-src 'self' https:"))
    assert "CSP-WILDCARD-SCRIPT" in rules(doc(base + "default-src *"))
    assert "CSP-WILDCARD-SCRIPT" in rules(doc(base + "script-src 'self' data:"))
    assert "CSP-WILDCARD-SCRIPT" not in rules(doc(GOOD))
    assert "CSP-BROAD-HOST" in rules(doc(base + "script-src *.test"))
    assert "CSP-BROAD-HOST" in rules(doc(base + "script-src https://*"))
    assert "CSP-BROAD-HOST" not in rules(doc(base + "script-src *.cdn.example.com"))


def test_risky_host_heuristic():
    base = "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
    assert "CSP-RISKY-HOST" in rules(doc(base + "script-src 'self' jsonp.example.net"))
    assert "CSP-RISKY-HOST" not in rules(doc(base + "script-src 'self' static.example.com"))


def test_intersection_of_enforced_policies():
    # The second policy restores object-src 'none' and base-uri, so the combination is protected.
    combined = "script-src 'self', object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    r = rules(doc(combined))
    assert "CSP-OBJECT-SRC" not in r and "CSP-BASE-URI" not in r


def test_nonce_reuse_across_responses_and_weak_nonce():
    pol = "script-src 'nonce-abc12345'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    r = rules(doc(pol), doc(pol, url="https://site.example.com/b"))
    assert {"CSP-NONCE-REUSE", "CSP-NONCE-WEAK"} <= r
    assert "CSP-NONCE-REUSE" not in rules(doc(pol))


def test_deprecated_unknown_duplicate_invalid():
    pol = GOOD + "; report-uri /r; plugin-types application/pdf; scirpt-src 'self'; base-uri 'self'; img-src 'self' x'"
    r = rules(doc(pol))
    assert {"CSP-DEPRECATED", "CSP-UNKNOWN-DIRECTIVE", "CSP-DUPLICATE", "CSP-INVALID-SOURCE"} <= r
    assert "CSP-DEPRECATED" not in rules(doc(GOOD + "; report-uri /r; report-to main"))


def test_xfo_only_vs_framing():
    assert "CSP-XFO-ONLY" in rules(doc("default-src 'self'", extra=[("x-frame-options", "SAMEORIGIN")]))
    assert "CSP-FRAMING" in rules(doc("default-src 'self'", extra=[("x-frame-options", "ALLOWALL")]))
