"""Compare two policies: per-directive source changes and concrete probe requests."""

from __future__ import annotations

from dataclasses import dataclass, field

from .csp import CSPList, classify_source
from .evaluate import Request, evaluate, fallback_list
from .urls import Origin, parse_origin

COMPARED = [
    "script-src-elem", "script-src-attr", "style-src-elem", "style-src-attr", "img-src", "connect-src",
    "font-src", "media-src", "object-src", "frame-src", "worker-src", "manifest-src",
    "base-uri", "form-action", "frame-ancestors",
]
URL_KINDS = {
    "script-src-elem": "script", "style-src-elem": "style", "img-src": "image", "connect-src": "fetch",
    "font-src": "font", "media-src": "video", "object-src": "object", "frame-src": "iframe",
    "worker-src": "worker", "manifest-src": "manifest", "base-uri": "base", "form-action": "form",
    "frame-ancestors": "frame-ancestor",
}


@dataclass
class DirectiveChange:
    directive: str
    old: list[str] | None
    new: list[str] | None
    added: list[str]
    removed: list[str]


@dataclass
class ProbeChange:
    kind: str
    url: str | None
    label: str
    old: str
    new: str

    @property
    def direction(self) -> str:
        return "looser" if self.old == "blocked" and self.new != "blocked" else "stricter"


@dataclass
class PolicyDiff:
    directives: list[DirectiveChange] = field(default_factory=list)
    probes: list[ProbeChange] = field(default_factory=list)
    probe_count: int = 0

    @property
    def looser(self) -> list[ProbeChange]:
        return [p for p in self.probes if p.direction == "looser"]

    @property
    def stricter(self) -> list[ProbeChange]:
        return [p for p in self.probes if p.direction == "stricter"]

    def to_dict(self) -> dict:
        return {
            "directives": [vars(d) for d in self.directives],
            "probes_run": self.probe_count,
            "looser": [vars(p) | {"direction": "looser"} for p in self.looser],
            "stricter": [vars(p) | {"direction": "stricter"} for p in self.stricter],
        }


def _effective(csp: CSPList, name: str) -> list[str] | None:
    """Effective source list for the first enforced policy that has one (or report-only if none)."""
    for p in csp.enforced or csp.report_only:
        for n in fallback_list(name) or [name]:
            if n in p:
                return p.directives[n].value
    return None


def _probe_urls(csps: list[CSPList], origin: Origin) -> list[str]:
    urls = [f"{origin.serialize()}/app.js", f"http://{origin.host}/app.js", "https://evil.example.net/x.js",
            "data:text/javascript,1", f"{origin.serialize()}/static/lib/app.js"]
    for csp in csps:
        for p in csp.policies:
            for d in p.directives.values():
                for v in d.value:
                    e = classify_source(v)
                    if e.kind == "host" and e.host:
                        host = "sub" + e.host[1:] if e.host.startswith("*.") else e.host
                        if host == "*":
                            host = "any.example.net"
                        port = f":{e.port}" if e.port and e.port != "*" else ""
                        path = e.path or "/"
                        if path.endswith("/"):
                            path += "x.js"
                        urls.append(f"{e.scheme or 'https'}://{host}{port}{path}")
                        if e.path and e.path.endswith("/"):
                            urls.append(f"{e.scheme or 'https'}://{host}{port}/other.js")
                    elif e.kind == "scheme" and e.scheme in ("http", "https"):
                        urls.append(f"{e.scheme}://scheme-probe.example.net/x.js")
    return list(dict.fromkeys(urls))


def _nonces(csps: list[CSPList]) -> list[str]:
    out = []
    for csp in csps:
        for p in csp.policies:
            for d in p.directives.values():
                out += [classify_source(v).value or "" for v in d.value if classify_source(v).kind == "nonce"]
    return list(dict.fromkeys(out))


def diff_policies(old: CSPList, new: CSPList, self_origin: str) -> PolicyDiff:
    origin = parse_origin(self_origin)
    result = PolicyDiff()
    for name in COMPARED:
        a, b = _effective(old, name), _effective(new, name)
        if a != b:
            sa, sb = set(a or []), set(b or [])
            result.directives.append(
                DirectiveChange(name, a, b, sorted(sb - sa), sorted(sa - sb))
            )
    probes: list[tuple[Request, str]] = []
    urls = _probe_urls([old, new], origin)
    for _directive, kind in URL_KINDS.items():
        for u in urls:
            probes.append((Request(kind, url=u), f"{kind} {u}"))
    for n in _nonces([old, new]):
        probes.append((Request("script", url="https://evil.example.net/x.js", nonce=n), f"script with nonce {n}"))
        probes.append((Request("inline-script", nonce=n), f"inline script with nonce {n}"))
    probes += [
        (Request("inline-script"), "inline script, no nonce"),
        (Request("script-attr", source="alert(1)"), "event handler attribute"),
        (Request("navigation", source="alert(1)"), "javascript: URL"),
        (Request("inline-style"), "inline <style>, no nonce"),
        (Request("style-attr", source="color:red"), "style attribute"),
        (Request("eval"), "eval()"),
        (Request("script", url="https://evil.example.net/x.js", parser_inserted=False),
         "script inserted by trusted script (strict-dynamic case)"),
    ]
    result.probe_count = len(probes)
    for req, label in probes:
        a = evaluate(old, req, origin).verdict
        b = evaluate(new, req, origin).verdict
        if (a == "blocked") != (b == "blocked"):
            result.probes.append(ProbeChange(req.kind, req.url, label, a, b))
    return result
