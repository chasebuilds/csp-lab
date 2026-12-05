"""Self-contained HTML report. No external requests; the page carries its own strict CSP."""

from __future__ import annotations

import html
import json
from importlib import resources

from .analyze import Report
from .conformance import load_cases, run_case
from .evaluate import hash_source
from .findings import RULES


def _asset(name: str) -> str:
    return resources.files("csp_lab").joinpath(f"report/{name}").read_text(encoding="utf-8")


def _json_for_script(data: object) -> str:
    # Keep the JSON inert inside <script type="application/json">.
    return json.dumps(data).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def page_policy(script: str, style: str) -> str:
    return (
        "default-src 'none'; "
        f"script-src '{hash_source(script)}'; "
        f"style-src '{hash_source(style)}'; "
        "img-src data:; base-uri 'none'; form-action 'none'; object-src 'none'"
    )


def render_html(report: Report, default_policy: str | None = None, default_self: str | None = None) -> str:
    data = report.to_dict()
    for i, f in enumerate(data["findings"]):
        f["_i"] = i
    cases = load_cases()
    for c in cases:
        c["python"] = run_case(c)[1]
    data["conformance"] = cases
    data["rules"] = [vars(r) for r in sorted(RULES.values(), key=lambda r: r.id)]
    enforced = [p for p in report.policies if p.disposition == "enforce"]
    if default_policy is None and enforced:
        default_policy = "; ".join(" ".join([n, *v]) for n, v in enforced[0].directives)
        default_self = default_self or enforced[0].url
    data["default_policy"] = default_policy
    data["default_self"] = default_self
    style = "\n" + _asset("report.css")
    script = "\n" + _asset("evaluator.js") + "\n" + _asset("app.js")
    csp = page_policy(script, style)
    has_extras = bool(report.extras.get("diff") or report.extras.get("suggestion"))
    extras_button = '<button type="button" data-view="extras">Diff / suggest</button>' if has_extras else ""
    srcs = html.escape(", ".join(report.sources) or "input")
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{html.escape(csp)}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>csp-lab report</title>
<style>{style}</style>
</head>
<body>
<div class="room" aria-hidden="true"><i class="panel"></i><i class="shelf"></i><i class="monitor"></i><i class="lock"></i><i class="lamp"></i><i class="sofa"></i><i class="plant"></i><i class="table"></i></div>
<div class="app">
  <header class="bar glass">
    <div class="who"><b>CSP</b><span>csp-lab report</span></div>
    <div class="mid" data-tip="synth" tabindex="0">Offline analysis of saved headers: {srcs}</div>
    <button type="button" class="chip" id="theme" aria-label="Toggle light or dark theme">Theme</button>
  </header>
  <main class="stage glass" id="stage"><noscript>This report needs JavaScript for its views. The JSON output has the same data.</noscript></main>
</div>
<nav class="dock glass" aria-label="Views">
  <button type="button" data-view="overview">Overview</button>
  <button type="button" data-view="findings">Findings</button>
  <button type="button" data-view="policies">Policies</button>
  <button type="button" data-view="evaluator">Would this load?</button>
  <button type="button" data-view="rules">Rules</button>{extras_button}
</nav>
<div class="tip" id="tip" role="tooltip"></div>
<script type="application/json" id="report-data">{_json_for_script(data)}</script>
<script>{script}</script>
</body>
</html>
"""
