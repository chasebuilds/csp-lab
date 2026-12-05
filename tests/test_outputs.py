import json
import re

from csp_lab.analyze import analyze
from csp_lab.evaluate import hash_source
from csp_lab.findings import RULES
from csp_lab.html_report import render_html
from csp_lab.inputs import Exchange
from csp_lab.render import render_json, render_sarif, render_text


def sample_report():
    ex = Exchange(url="https://site.example.com/", source="sample.har",
                  response_headers=[("content-type", "text/html"),
                                    ("content-security-policy", "script-src 'self' 'unsafe-inline'"),
                                    ("set-cookie", "sessionid=1")])
    return analyze([ex])


def test_sarif_shape():
    doc = json.loads(render_sarif(sample_report()))
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "csp-lab"
    ids = [r["id"] for r in driver["rules"]]
    assert ids == sorted(RULES)
    assert run["results"]
    for res in run["results"]:
        assert driver["rules"][res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["level"] in ("error", "warning", "note")
        assert res["message"]["text"]
        loc = res["locations"][0]
        assert loc["physicalLocation"]["artifactLocation"]["uri"] == "sample.har"
        assert loc["logicalLocations"][0]["name"] == "https://site.example.com/"
    for rule in driver["rules"]:
        assert rule["defaultConfiguration"]["level"] in ("error", "warning", "note")
        assert float(rule["properties"]["security-severity"]) > 0


def test_json_and_text():
    report = sample_report()
    data = json.loads(render_json(report))
    assert data["tool"] == "csp-lab" and data["counts"]["high"] >= 1
    assert {"rule_id", "severity", "title", "explanation", "fix", "url", "evidence"} <= set(data["findings"][0])
    text = render_text(report)
    assert "CSP-UNSAFE-INLINE" in text


def test_html_is_self_contained_and_carries_matching_csp():
    page = render_html(sample_report())
    meta = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', page).group(1)
    meta = meta.replace("&#x27;", "'")
    assert "default-src 'none'" in meta
    scripts = re.findall(r"<script>(.*?)</script>", page, re.S)
    styles = re.findall(r"<style>(.*?)</style>", page, re.S)
    assert len(scripts) == 1 and len(styles) == 1
    assert f"'{hash_source(scripts[0])}'" in meta
    assert f"'{hash_source(styles[0])}'" in meta
    # No external loads: no src/href to http(s), no @import, no url(http
    assert not re.search(r'(src|href)\s*=\s*"https?:', page)
    assert "@import" not in page and "url(http" not in page
    assert "fonts.googleapis" not in page
    # No inline style attributes (the page's own CSP would block them)
    assert ' style="' not in page
    assert "prefers-color-scheme: dark" in page and 'data-theme="dark"' in page


def test_html_escapes_hostile_values():
    ex = Exchange(url="https://site.example.com/</script><b>x", source="x.har",
                  response_headers=[("content-type", "text/html")])
    page = render_html(analyze([ex]))
    data_block = re.search(r'<script type="application/json" id="report-data">(.*?)</script>', page, re.S).group(1)
    assert "</script>" not in data_block
    assert json.loads(data_block)["findings"][0]["url"].endswith("</script><b>x")
