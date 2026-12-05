import pytest

from csp_lab.csp import parse_policy_string
from csp_lab.evaluate import (
    Request,
    evaluate,
    fallback_list,
    hash_source,
    host_part_match,
    path_part_match,
    scheme_part_match,
)

SELF = "https://site.example.com"


def verdict(policy, req, self_url=SELF, report_only=None):
    csp = parse_policy_string(policy)
    if report_only:
        csp.policies += parse_policy_string(report_only, disposition="report").policies
    return evaluate(csp, req, self_url)


@pytest.mark.parametrize(
    ("name", "chain"),
    [
        ("script-src-elem", ["script-src-elem", "script-src", "default-src"]),
        ("script-src-attr", ["script-src-attr", "script-src", "default-src"]),
        ("style-src-elem", ["style-src-elem", "style-src", "default-src"]),
        ("style-src-attr", ["style-src-attr", "style-src", "default-src"]),
        ("worker-src", ["worker-src", "child-src", "script-src", "default-src"]),
        ("frame-src", ["frame-src", "child-src", "default-src"]),
        ("img-src", ["img-src", "default-src"]),
        ("base-uri", []),
    ],
)
def test_fallback_lists(name, chain):
    assert fallback_list(name) == chain


def test_script_src_elem_takes_priority_over_script_src():
    d = verdict("script-src https://cdn.example.com; script-src-elem 'self'",
                Request("script", url="https://cdn.example.com/a.js"))
    assert not d.allowed
    assert d.per_policy[0].directive == "script-src-elem"


def test_worker_falls_back_through_child_src_then_script_src():
    assert verdict("child-src https://w.example.com; script-src 'self'",
                   Request("worker", url="https://w.example.com/w.js")).allowed
    assert not verdict("script-src 'self'; default-src https://w.example.com",
                       Request("worker", url="https://w.example.com/w.js")).allowed


def test_self_scheme_upgrade_only_upward():
    assert verdict("script-src 'self'", Request("script", url="https://example.com/a.js"), "http://example.com").allowed
    assert not verdict("script-src 'self'", Request("script", url="http://example.com/a.js"),
                       "https://example.com").allowed
    assert verdict("connect-src 'self'", Request("fetch", url="wss://example.com/s"), "https://example.com").allowed
    assert not verdict("script-src 'self'", Request("script", url="https://example.com:8443/a.js"),
                       "https://example.com").allowed


def test_strict_dynamic_ignores_hosts_and_honors_parser_inserted():
    pol = "script-src 'nonce-abc' 'strict-dynamic' https://cdn.example.com 'self' 'unsafe-inline'"
    assert not verdict(pol, Request("script", url="https://cdn.example.com/a.js")).allowed
    assert verdict(pol, Request("script", url="https://cdn.example.com/a.js", nonce="abc")).allowed
    assert verdict(pol, Request("script", url="https://other.example.net/a.js", parser_inserted=False)).allowed
    assert not verdict(pol, Request("inline-script")).allowed


def test_nonce_cancels_unsafe_inline():
    pol = "script-src 'unsafe-inline' 'nonce-abc'"
    d = verdict(pol, Request("inline-script"))
    assert not d.allowed
    assert any("unsafe-inline' is ignored" in s for s in d.per_policy[0].steps)
    assert verdict(pol, Request("inline-script", nonce="abc")).allowed
    assert verdict("script-src 'unsafe-inline'", Request("inline-script")).allowed


def test_hash_matches_inline_and_unsafe_hashes_for_attributes():
    h = hash_source("doThing()")
    assert verdict(f"script-src '{h}'", Request("inline-script", source="doThing()")).allowed
    assert not verdict(f"script-src '{h}'", Request("script-attr", source="doThing()")).allowed
    assert verdict(f"script-src 'unsafe-hashes' '{h}'", Request("script-attr", source="doThing()")).allowed
    assert verdict(f"script-src '{h}'", Request("inline-script", hash=h)).allowed


@pytest.mark.parametrize(
    ("a", "b", "ok"),
    [
        ("/js/", "/js/app.js", True),
        ("/js/", "/js/sub/app.js", True),
        ("/js/", "/jsx/app.js", False),
        ("/js", "/js", True),
        ("/js", "/js/", False),
        ("/js", "/js/app.js", False),
        ("/js/app.js", "/js/app.js", True),
        ("/", "", True),
        ("", "/anything", True),
        ("/a%20b/", "/a b/c", True),
    ],
)
def test_path_part_matching(a, b, ok):
    assert path_part_match(a, b) is ok


def test_path_trailing_slash_through_evaluator():
    pol = "script-src https://cdn.example.com/lib/"
    assert verdict(pol, Request("script", url="https://cdn.example.com/lib/x.js")).allowed
    assert not verdict(pol, Request("script", url="https://cdn.example.com/library.js")).allowed
    assert verdict(pol, Request("script", url="https://cdn.example.com/other.js", redirect_count=1)).allowed


def test_scheme_and_host_matching_helpers():
    assert scheme_part_match("http", "https") and not scheme_part_match("https", "http")
    assert scheme_part_match("ws", "https") and scheme_part_match("wss", "https")
    assert host_part_match("*.example.com", "a.b.example.com")
    assert not host_part_match("*.example.com", "example.com")
    assert not host_part_match("192.0.2.1", "192.0.2.1")
    assert host_part_match("*", "anything.example.net")


def test_star_does_not_cover_data_or_blob():
    assert not verdict("img-src *", Request("image", url="data:image/png;base64,AA==")).allowed
    assert verdict("img-src * data:", Request("image", url="data:image/png;base64,AA==")).allowed


def test_multiple_policies_intersect():
    pol = "default-src 'self' https://a.example.com, script-src https://a.example.com/"
    assert verdict(pol, Request("script", url="https://a.example.com/x.js")).allowed
    assert not verdict(pol, Request("script", url=f"{SELF}/x.js")).allowed  # second policy blocks


def test_report_only_never_blocks_but_reports():
    d = verdict("script-src *", Request("script", url="https://x.example.net/a.js"), report_only="script-src 'self'")
    assert d.allowed and d.reported
    assert d.verdict == "allowed (report-only violation)"


def test_eval_uses_script_src_then_default_src():
    assert not verdict("script-src-elem 'unsafe-eval'; default-src 'self'", Request("eval")).allowed
    assert verdict("default-src 'self' 'unsafe-eval'", Request("eval")).allowed
    assert verdict("img-src 'none'", Request("eval")).allowed


def test_frame_ancestors_and_base_uri_have_no_fallback():
    assert verdict("default-src 'none'", Request("frame-ancestor", url="https://x.example.net/")).allowed
    assert not verdict("frame-ancestors 'self'", Request("frame-ancestor", url="https://x.example.net/")).allowed
    assert verdict("default-src 'none'", Request("base", url="https://x.example.net/")).allowed


def test_integrity_must_be_subset_of_hashes():
    h = hash_source("x")
    assert verdict(f"script-src '{h}'", Request("script", url="https://x.example.net/a.js", integrity=h)).allowed
    assert not verdict(f"script-src '{h}'",
                       Request("script", url="https://x.example.net/a.js", integrity=f"{h} sha512-zz")).allowed


def test_unknown_kind_rejected():
    with pytest.raises(ValueError):
        verdict("default-src 'self'", Request("teleport", url="https://x.example.net/"))


def test_explain_lists_steps():
    lines = verdict("default-src 'none'", Request("image", url="https://x.example.net/a.png")).explain()
    assert lines[0] == "Effective directive: img-src"
    assert any("fallback list img-src -> default-src" in line for line in lines)
    assert lines[-1].startswith("Result: blocked")
