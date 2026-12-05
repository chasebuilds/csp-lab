"""Text, JSON and SARIF 2.1.0 output."""

from __future__ import annotations

import hashlib
import json

from . import __version__
from .analyze import Report
from .findings import RULES, SEVERITIES

SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"high": "8.0", "medium": "5.0", "low": "3.0", "info": "1.0"}


def render_text(report: Report) -> str:
    c = report.counts()
    lines = [
        f"csp-lab {report.version}: {report.exchanges} responses, {report.documents} HTML documents, "
        f"{len(report.policies)} policies",
        "Findings: " + ", ".join(f"{c[s]} {s}" for s in SEVERITIES),
        "",
    ]
    for f in report.findings:
        lines.append(f"[{f.severity.upper():6}] {f.rule_id}: {f.rule.title}")
        lines.append(f"         {f.url}  ({f.source} #{f.entry})")
        lines.append(f"         evidence: {f.evidence}")
        lines.append(f"         fix: {f.rule.fix}")
    if not report.findings:
        lines.append("No findings.")
    for key, payload in report.extras.items():
        lines += ["", f"== {key} ==", json.dumps(payload, indent=2)]
    return "\n".join(lines) + "\n"


def render_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2) + "\n"


def render_sarif(report: Report) -> str:
    rule_ids = sorted(RULES)
    index = {r: i for i, r in enumerate(rule_ids)}
    rules = []
    for rid in rule_ids:
        r = RULES[rid]
        rules.append({
            "id": rid,
            "name": rid.title().replace("-", ""),
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.explanation},
            "help": {"text": f"{r.explanation} Fix: {r.fix}", "markdown": f"{r.explanation}\n\n**Fix:** {r.fix}"},
            "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
            "properties": {"tags": ["security"], "security-severity": SECURITY_SEVERITY[r.severity],
                           "severity": r.severity},
        })
    results = []
    for f in report.findings:
        fp = hashlib.sha256(f"{f.rule_id}|{f.url}|{f.evidence}".encode()).hexdigest()[:32]
        results.append({
            "ruleId": f.rule_id,
            "ruleIndex": index[f.rule_id],
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.rule.title}: {f.evidence} ({f.url})"},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": f.source}},
                "logicalLocations": [{"name": f.url, "kind": "resource"}],
            }],
            "partialFingerprints": {"cspLab/v1": fp},
            "properties": {"url": f.url, "entry": f.entry, "severity": f.severity},
        })
    doc = {
        "$schema": "https://www.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "csp-lab", "version": __version__, "semanticVersion": __version__,
                                "rules": rules}},
            "artifacts": [{"location": {"uri": s}} for s in report.sources],
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2) + "\n"
