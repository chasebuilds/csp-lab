import pytest

from csp_lab.headers import check_cookie, check_exchange, parse_hsts, parse_set_cookie
from csp_lab.inputs import Exchange
from csp_lab.sf import SFError, Token, parse_dictionary


def cookie_rules(line, https=True):
    return {r for r, _ in check_cookie(parse_set_cookie(line), https)}


def test_host_prefix_rules():
    assert cookie_rules("__Host-sid=1; Secure; Path=/; HttpOnly; SameSite=Lax") == set()
    assert "COOKIE-PREFIX" in cookie_rules("__Host-sid=1; Secure; HttpOnly; SameSite=Lax")  # no Path
    assert "COOKIE-PREFIX" in cookie_rules("__Host-sid=1; Secure; Path=/app; HttpOnly; SameSite=Lax")
    assert "COOKIE-PREFIX" in cookie_rules("__Host-sid=1; Secure; Path=/; Domain=site.example.com; SameSite=Lax")
    assert "COOKIE-PREFIX" in cookie_rules("__Host-sid=1; Path=/; HttpOnly; SameSite=Lax")


def test_secure_prefix_is_case_insensitive():
    assert "COOKIE-PREFIX" in cookie_rules("__SECURE-x=1; SameSite=Lax")
    assert "COOKIE-PREFIX" not in cookie_rules("__Secure-x=1; Secure; SameSite=Lax")


def test_samesite_none_requires_secure_and_other_flags():
    assert "COOKIE-SAMESITE-NONE" in cookie_rules("pref=1; SameSite=None")
    assert "COOKIE-SAMESITE-NONE" not in cookie_rules("pref=1; SameSite=None; Secure")
    assert "COOKIE-HTTPONLY" in cookie_rules("session_id=1; Secure; SameSite=Lax")
    assert "COOKIE-SECURE" in cookie_rules("theme=dark; SameSite=Lax")
    assert "COOKIE-SECURE" not in cookie_rules("theme=dark; SameSite=Lax", https=False)
    assert "COOKIE-SAMESITE-MISSING" in cookie_rules("theme=dark; Secure")


def test_hsts_parsing():
    h = parse_hsts('max-age="31536000"; includeSubDomains; preload')
    assert (h.max_age, h.include_subdomains, h.preload, h.errors) == (31536000, True, True, [])
    assert parse_hsts("includeSubDomains").errors == ["no max-age"]
    assert parse_hsts("max-age=1; max-age=2").errors


def _doc(*headers, url="https://site.example.com/", req=()):
    return Exchange(url=url, response_headers=[("content-type", "text/html"), *headers], request_headers=list(req))


def rules(ex):
    return {f.rule_id for f in check_exchange(ex)}


def test_hsts_preload_requirements():
    assert "HSTS-PRELOAD" in rules(_doc(("strict-transport-security", "max-age=31536000; preload")))
    assert "HSTS-PRELOAD" in rules(_doc(("strict-transport-security", "max-age=600; includeSubDomains; preload")))
    assert "HSTS-SHORT" in rules(_doc(("strict-transport-security", "max-age=600")))
    assert "HSTS-MISSING" in rules(_doc())
    assert "HSTS-MISSING" not in rules(_doc(url="http://site.example.com/"))


def test_cors_checks():
    reflect = _doc(("access-control-allow-origin", "https://evil.test"), ("access-control-allow-credentials", "true"),
                   req=[("Origin", "https://evil.test")])
    assert "CORS-REFLECT" in rules(reflect)
    same_site = _doc(("access-control-allow-origin", "https://app.example.com"),
                     ("access-control-allow-credentials", "true"), req=[("Origin", "https://app.example.com")])
    assert "CORS-REFLECT" not in rules(same_site)
    assert "CORS-NULL" in rules(_doc(("access-control-allow-origin", "null")))
    assert "CORS-WILDCARD-CREDS" in rules(_doc(("access-control-allow-origin", "*"),
                                               ("access-control-allow-credentials", "true")))


def test_cache_on_authenticated_response():
    req = [("Authorization", "Bearer x")]
    assert "CACHE-AUTH" in rules(_doc(("cache-control", "public, max-age=60"), req=req))
    assert "CACHE-AUTH" not in rules(_doc(("cache-control", "no-store"), req=req))
    assert "CACHE-AUTH" not in rules(_doc(("cache-control", "public, max-age=60")))


def test_referrer_permissions_coop():
    assert "REFERRER-UNSAFE" in rules(_doc(("referrer-policy", "no-referrer, unsafe-url")))
    assert "REFERRER-UNSAFE" not in rules(_doc(("referrer-policy", "unsafe-url, strict-origin")))
    assert "REFERRER-INVALID" in rules(_doc(("referrer-policy", "sometimes")))
    assert "PP-WILDCARD" in rules(_doc(("permissions-policy", "camera=*, fullscreen=*")))
    assert "PP-WILDCARD" not in rules(_doc(("permissions-policy", "fullscreen=*")))
    assert "PP-INVALID" in rules(_doc(("permissions-policy", "camera=(self")))
    assert "COOP-MISSING" in rules(_doc())
    assert "COOP-INVALID" in rules(_doc(("cross-origin-opener-policy", "strict")))
    assert "CORP-INVALID" in rules(_doc(("cross-origin-resource-policy", "anyone")))


def test_structured_field_dictionary():
    d = parse_dictionary('camera=(), geolocation=(self "https://a.example.com"), fullscreen=*, a;p=1, b=?0')
    assert d["camera"] == ([], {})
    items = d["geolocation"][0]
    assert items[0][0] == Token("self") and items[1][0] == "https://a.example.com"
    assert d["fullscreen"][0] == Token("*")
    assert d["a"] == (True, {"p": 1})
    assert d["b"][0] is False
    assert parse_dictionary("a=1, a=2")["a"][0] == 2  # last duplicate wins
    for bad in ("a=1,", "Camera=()", "a=(1", 'a="x', "a=1 b=2"):
        with pytest.raises(SFError):
            parse_dictionary(bad)
