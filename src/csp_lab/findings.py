"""Finding type and the rule catalog (id, severity, explanation, fix)."""

from __future__ import annotations

from dataclasses import asdict, dataclass

SEVERITIES = ["high", "medium", "low", "info"]


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    title: str
    explanation: str
    fix: str


def _r(id_: str, severity: str, title: str, explanation: str, fix: str) -> Rule:
    return Rule(id_, severity, title, explanation, fix)


RULES: dict[str, Rule] = {
    r.id: r
    for r in [
        _r("CSP-MISSING", "high", "No enforced Content-Security-Policy on an HTML response",
           "Without an enforced policy the page has no CSP defence against injected script.",
           "Send a Content-Security-Policy header; start from `csp-lab suggest` output."),
        _r("CSP-OBJECT-SRC", "medium", "object-src is not 'none'",
           "Plugin content (object/embed) falls back to default-src or is unrestricted. Plugins can run "
           "script outside the page's script-src.",
           "Add `object-src 'none'`."),
        _r("CSP-BASE-URI", "medium", "base-uri is missing",
           "base-uri has no fallback to default-src. An injected <base> tag can re-point every relative "
           "script URL, including nonced ones, to an attacker host.",
           "Add `base-uri 'none'` (or 'self')."),
        _r("CSP-UNSAFE-INLINE", "high", "'unsafe-inline' allows inline script",
           "The effective script directive has 'unsafe-inline' with no nonce, hash or 'strict-dynamic' to "
           "cancel it, so any injected inline script or event handler runs.",
           "Replace 'unsafe-inline' with per-response nonces or hashes."),
        _r("CSP-UNSAFE-EVAL", "medium", "'unsafe-eval' allows string-to-code",
           "eval(), new Function() and string timers are allowed, which turns DOM injection of strings into "
           "script execution.",
           "Remove 'unsafe-eval' and refactor code that compiles strings."),
        _r("CSP-WILDCARD-SCRIPT", "high", "Wildcard or scheme-only source in a script directive",
           "`*`, `https:`, `http:`, `data:` or `blob:` in script-src lets script load from almost anywhere, "
           "which defeats the policy.",
           "List exact hosts, or use nonces with 'strict-dynamic'."),
        _r("CSP-BROAD-HOST", "medium", "Overly broad host wildcard in a script directive",
           "A wildcard covering a whole top-level domain (for example `*.net`) or any host (`https://*`) "
           "trusts hosts you do not control.",
           "Name the specific hosts that serve your script."),
        _r("CSP-RISKY-HOST", "medium", "Script host known to serve third-party content (heuristic)",
           "The host is on a small heuristic list of public CDNs, upload hosts or JSONP endpoints where other "
           "people can place script. This is a heuristic, not proof of a bypass.",
           "Self-host the script or pin it with a hash or SRI plus a nonce-based policy."),
        _r("CSP-FRAMING", "medium", "No clickjacking protection",
           "There is no enforced frame-ancestors directive and no X-Frame-Options header, so any site can "
           "frame the page.",
           "Add `frame-ancestors 'self'` (or 'none')."),
        _r("CSP-XFO-ONLY", "info", "Framing control relies on X-Frame-Options only",
           "X-Frame-Options works, but frame-ancestors is the CSP3 replacement and overrides it when enforced.",
           "Add `frame-ancestors` matching your X-Frame-Options value."),
        _r("CSP-REPORT-ONLY", "medium", "Policy is report-only with no enforced policy",
           "Content-Security-Policy-Report-Only only reports violations; nothing is blocked.",
           "Promote the policy to Content-Security-Policy once reports are clean."),
        _r("CSP-NONCE-REUSE", "high", "Same nonce seen in more than one response",
           "CSP3 says a server MUST generate a unique nonce each time it transmits a policy. A reused nonce "
           "can be learned once and replayed by an attacker.",
           "Generate a fresh random nonce (128 bits or more) per response."),
        _r("CSP-NONCE-WEAK", "medium", "Nonce shorter than 128 bits",
           "CSP3 says nonces SHOULD be at least 128 bits before encoding (22 base64 characters).",
           "Use 16 or more random bytes, base64-encoded."),
        _r("CSP-DEPRECATED", "low", "Deprecated or obsolete directive",
           "report-uri is deprecated in CSP3 in favour of report-to; some other names were dropped from CSP "
           "entirely and do nothing.",
           "Use report-to (keep report-uri alongside for older browsers); remove obsolete directives."),
        _r("CSP-UNKNOWN-DIRECTIVE", "low", "Unknown directive name",
           "The name is not a CSP3 directive, so browsers ignore it. Often a typo.",
           "Fix the spelling or remove it."),
        _r("CSP-DUPLICATE", "low", "Duplicate directive ignored",
           "CSP3 parsing keeps the first occurrence of a directive and ignores later ones.",
           "Merge the duplicate directives into one."),
        _r("CSP-INVALID-SOURCE", "low", "Source expression does not parse",
           "The value matches no source-expression form, so it never matches anything.",
           "Check quoting: keywords, nonces and hashes need single quotes."),
        _r("HSTS-MISSING", "medium", "No Strict-Transport-Security on an HTTPS page",
           "Without HSTS a first visit or a typed http:// URL can be downgraded.",
           "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains`."),
        _r("HSTS-SHORT", "low", "HSTS max-age under one year",
           "A short max-age lets protection lapse between visits. One year is also the preload minimum.",
           "Raise max-age to 31536000 or more once the rollout is stable."),
        _r("HSTS-PRELOAD", "medium", "preload token without meeting preload requirements",
           "hstspreload.org requires max-age of at least 31536000, includeSubDomains, and preload.",
           "Add the missing parts, or drop `preload` until you are ready."),
        _r("HSTS-INVALID", "low", "Strict-Transport-Security does not parse",
           "The header has no valid max-age, so browsers ignore it.",
           "Use `max-age=<seconds>` with optional includeSubDomains."),
        _r("XCTO-MISSING", "low", "X-Content-Type-Options: nosniff missing",
           "Without nosniff, browsers may sniff a response into a script or style type.",
           "Send `X-Content-Type-Options: nosniff` on every response."),
        _r("REFERRER-UNSAFE", "low", "Referrer-Policy leaks full URLs",
           "`unsafe-url` sends the full URL cross-origin, and `no-referrer-when-downgrade` sends it to every "
           "HTTPS site.",
           "Use `strict-origin-when-cross-origin` or stricter."),
        _r("REFERRER-INVALID", "info", "Referrer-Policy has no recognized value",
           "Unknown tokens are ignored, so the browser default applies.",
           "Use a value from the Referrer Policy spec."),
        _r("PP-INVALID", "low", "Permissions-Policy is not a valid structured-field dictionary",
           "A header that fails structured-field parsing is ignored in full.",
           "Use the dictionary form, for example `camera=(), geolocation=(self)`."),
        _r("PP-WILDCARD", "low", "Powerful feature delegated to every origin",
           "A powerful feature (camera, microphone, geolocation, payment and similar) is allowed for `*`.",
           "Use `()` to disable it or list specific origins."),
        _r("COOP-MISSING", "info", "No Cross-Origin-Opener-Policy on an HTML page",
           "Without COOP, cross-origin windows you open, or that open you, keep a reference to your window.",
           "Send `Cross-Origin-Opener-Policy: same-origin` (or same-origin-allow-popups)."),
        _r("COOP-INVALID", "low", "Unrecognized Cross-Origin-Opener-Policy value",
           "An unknown value is ignored.", "Use same-origin, same-origin-allow-popups or unsafe-none."),
        _r("COEP-INVALID", "low", "Unrecognized Cross-Origin-Embedder-Policy value",
           "An unknown value is ignored.", "Use require-corp, credentialless or unsafe-none."),
        _r("CORP-INVALID", "low", "Unrecognized Cross-Origin-Resource-Policy value",
           "An unknown value is ignored.", "Use same-origin, same-site or cross-origin."),
        _r("CORS-REFLECT", "high", "CORS reflects a cross-site Origin with credentials",
           "Access-Control-Allow-Origin echoes a foreign request Origin and Access-Control-Allow-Credentials is "
           "true, so that site can read authenticated responses.",
           "Check Origin against a fixed allowlist; never echo it blindly."),
        _r("CORS-NULL", "high", "CORS allows the null origin",
           "`Access-Control-Allow-Origin: null` is reachable from sandboxed iframes and data: documents that "
           "any site can create.",
           "Never allow `null`."),
        _r("CORS-WILDCARD-CREDS", "low", "CORS wildcard combined with credentials",
           "Browsers refuse `*` together with credentials, so this configuration is broken and often a sign "
           "that reflection is one edit away.",
           "Use an explicit allowlist."),
        _r("COOKIE-SECURE", "medium", "Cookie set over HTTPS without Secure",
           "The cookie will also be sent over plain HTTP, where it can be read or overwritten.",
           "Add `Secure`."),
        _r("COOKIE-HTTPONLY", "medium", "Session-like cookie without HttpOnly",
           "Script on the page (including injected script) can read the cookie. Name-based heuristic.",
           "Add `HttpOnly` to session and auth cookies."),
        _r("COOKIE-SAMESITE-NONE", "medium", "SameSite=None without Secure",
           "RFC 6265bis says user agents ignore a SameSite=None cookie that lacks Secure.",
           "Add `Secure`, or use SameSite=Lax."),
        _r("COOKIE-SAMESITE-MISSING", "low", "Cookie without a SameSite attribute",
           "Behaviour then depends on browser defaults, which differ.",
           "Set `SameSite=Lax` (or Strict) explicitly."),
        _r("COOKIE-PREFIX", "high", "Cookie breaks its __Host- or __Secure- prefix rules",
           "RFC 6265bis: __Secure- needs Secure; __Host- needs Secure, Path=/ and no Domain. Browsers reject "
           "the cookie, so the app silently loses it.",
           "Fix the attributes to match the prefix."),
        _r("CACHE-AUTH", "medium", "Authenticated response is cacheable",
           "The request carried credentials but the response lacks `Cache-Control: no-store` or `private`, so "
           "shared caches may store it.",
           "Send `Cache-Control: no-store` on authenticated responses."),
    ]
}


@dataclass
class Finding:
    rule_id: str
    url: str
    evidence: str
    source: str = "input"
    entry: int = 0

    @property
    def rule(self) -> Rule:
        return RULES[self.rule_id]

    @property
    def severity(self) -> str:
        return self.rule.severity

    def to_dict(self) -> dict:
        d = asdict(self)
        d.update(severity=self.severity, title=self.rule.title, explanation=self.rule.explanation,
                 fix=self.rule.fix)
        return d


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITIES.index(f.severity), f.rule_id, f.url, f.evidence))
