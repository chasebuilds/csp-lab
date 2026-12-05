from csp_lab.csp import (
    classify_source,
    parse_policy_string,
    parse_response_csp,
    parse_serialized_csp,
    split_header_list_values,
)


def test_directive_names_lowercased_and_values_split_on_ascii_whitespace():
    p = parse_serialized_csp("SCRIPT-Src  'self'\thttps://a.example.com\n'nonce-abc'")
    assert list(p.directives) == ["script-src"]
    assert p.get("script-src").value == ["'self'", "https://a.example.com", "'nonce-abc'"]


def test_duplicate_directive_first_wins():
    p = parse_serialized_csp("script-src 'none'; img-src *; SCRIPT-SRC 'self'")
    assert p.get("script-src").value == ["'none'"]
    assert p.duplicates == ["script-src"]


def test_empty_tokens_and_trailing_semicolons_ignored():
    p = parse_serialized_csp(" ; ;default-src 'self';;  ;")
    assert list(p.directives) == ["default-src"]


def test_non_ascii_token_skipped():
    p = parse_serialized_csp("script-src 'self'; img-src café.example.com; style-src 'self'")
    assert list(p.directives) == ["script-src", "style-src"]
    assert p.skipped_non_ascii == 1


def test_directive_without_value_kept_with_empty_list():
    p = parse_serialized_csp("upgrade-insecure-requests; img-src")
    assert p.get("upgrade-insecure-requests").value == []
    assert p.get("img-src").value == []


def test_comma_separates_policies_in_one_header():
    csp = parse_policy_string("default-src 'self', script-src 'none'")
    assert len(csp.policies) == 2
    assert csp.policies[1].get("script-src").value == ["'none'"]


def test_multiple_headers_and_report_only_disposition():
    headers = [
        ("Content-Security-Policy", "default-src 'self'"),
        ("content-security-policy-report-only", "script-src 'none'"),
        ("Content-Security-Policy", "img-src 'none', object-src 'none'"),
    ]
    csp = parse_response_csp(headers)
    assert [p.disposition for p in csp.policies] == ["enforce", "enforce", "enforce", "report"]
    assert len(csp.enforced) == 3 and len(csp.report_only) == 1


def test_empty_policies_dropped():
    csp = parse_response_csp([("content-security-policy", " , ;; ,default-src 'none'")])
    assert len(csp.policies) == 1


def test_split_respects_double_quotes():
    assert split_header_list_values('a "b,c", d') == ['a "b,c"', "d"]


def test_source_classification():
    assert classify_source("'SELF'").kind == "keyword"
    assert classify_source("'none'").kind == "none"
    assert classify_source("*").kind == "star"
    n = classify_source("'nonce-R4nd0m+/_-=='")
    assert n.kind == "nonce" and n.value == "R4nd0m+/_-=="
    h = classify_source("'SHA384-abc='")
    assert h.kind == "hash" and h.algorithm == "sha384"
    assert classify_source("https:").kind == "scheme"
    # Per the grammar, scheme-part allows '.', so this is a scheme-source, not a host.
    assert classify_source("example.com:").kind == "scheme"
    hs = classify_source("HTTPS://*.Example.com:8443/js/")
    assert (hs.kind, hs.scheme, hs.host, hs.port, hs.path) == ("host", "https", "*.example.com", "8443", "/js/")
    assert classify_source("example.com:*").port == "*"
    assert classify_source("'unsafe_inline'").kind == "invalid"
    assert classify_source("self").kind == "host"  # unquoted keyword is a host name
    assert classify_source("https://a.example.com/x;y").kind == "invalid"
