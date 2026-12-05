"""Run every check over a set of exchanges and collect a report."""

from __future__ import annotations

from dataclasses import dataclass, field

from . import __version__
from .csp import CSPList, parse_response_csp
from .csp_rules import check_response, nonce_reuse
from .findings import SEVERITIES, Finding, sort_findings
from .headers import check_exchange
from .inputs import Exchange


@dataclass
class PolicyView:
    url: str
    source: str
    entry: int
    disposition: str
    directives: list[tuple[str, list[str]]]
    duplicates: list[str]


@dataclass
class Report:
    sources: list[str]
    exchanges: int
    documents: int
    findings: list[Finding]
    policies: list[PolicyView] = field(default_factory=list)
    extras: dict = field(default_factory=dict)  # diff / suggestion payloads for renderers
    version: str = __version__

    def counts(self) -> dict[str, int]:
        return {s: sum(1 for f in self.findings if f.severity == s) for s in SEVERITIES}

    def to_dict(self) -> dict:
        return {
            "tool": "csp-lab",
            "version": self.version,
            "sources": self.sources,
            "exchanges": self.exchanges,
            "documents": self.documents,
            "counts": self.counts(),
            "findings": [f.to_dict() for f in self.findings],
            "policies": [
                {"url": p.url, "source": p.source, "entry": p.entry, "disposition": p.disposition,
                 "directives": [{"name": n, "value": v} for n, v in p.directives], "duplicates": p.duplicates}
                for p in self.policies
            ],
            **({"extras": self.extras} if self.extras else {}),
        }


def analyze(exchanges: list[Exchange], sources: list[str] | None = None) -> Report:
    findings: list[Finding] = []
    parsed: list[tuple[Exchange, CSPList]] = []
    views: list[PolicyView] = []
    for ex in exchanges:
        csp = parse_response_csp(ex.response_headers)
        parsed.append((ex, csp))
        findings.extend(check_response(ex, csp))
        findings.extend(check_exchange(ex))
        for p in csp.policies:
            views.append(PolicyView(ex.url, ex.source, ex.index, p.disposition,
                                    [(d.name, d.value) for d in p.directives.values()], p.duplicates))
    findings.extend(nonce_reuse([(ex, c) for ex, c in parsed if ex.is_document]))
    unique: dict[tuple, Finding] = {}
    for f in findings:
        unique.setdefault((f.rule_id, f.url, f.evidence, f.source), f)
    return Report(
        sources=sources or sorted({ex.source for ex in exchanges}),
        exchanges=len(exchanges),
        documents=sum(1 for ex in exchanges if ex.is_document),
        findings=sort_findings(list(unique.values())),
        policies=views,
    )
