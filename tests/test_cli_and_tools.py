import json
from pathlib import Path

import pytest

from csp_lab.cli import main
from csp_lab.csp import parse_policy_string
from csp_lab.diff import diff_policies
from csp_lab.evaluation import run_eval
from csp_lab.generate import generate, generate_sites
from csp_lab.inputs import load_har, parse_header_dump
from csp_lab.suggest import suggest_policy
from csp_lab.urls import display_path, is_absolute_any

ROOT = Path(__file__).resolve().parents[1]


def test_header_dump_parsing():
    text = ("@url https://site.example.com/\nHTTP/1.1 200 OK\nContent-Type: text/html\n"
            "Content-Security-Policy: default-src 'self';\n  object-src 'none'\n> Origin: https://a.example.com\n\n"
            "@url https://site.example.com/api\nContent-Type: application/json\n")
    exs = parse_header_dump(text)
    assert len(exs) == 2
    assert exs[0].status == 200 and "object-src 'none'" in exs[0].header("content-security-policy")
    assert exs[0].header("origin", response=False) == "https://a.example.com"
    assert exs[1].url.endswith("/api") and not exs[1].is_document


def test_generate_is_deterministic_and_uses_reserved_names(tmp_path):
    a = generate(5, tmp_path / "a", 8)
    b = generate(5, tmp_path / "b", 8)
    assert a == b
    assert (tmp_path / "a" / "site00.har").read_text() == (tmp_path / "b" / "site00.har").read_text()
    for site in generate_sites(5, 8):
        assert site.host.endswith((".example.com", ".example.net", ".test"))
    for har in (tmp_path / "a").glob("*.har"):
        for ex in load_har(har):
            host = ex.url.split("/")[2]
            assert host.endswith((".example.com", ".example.net", ".test")), host


def test_eval_small_run_has_no_hardened_false_positives(tmp_path):
    res = run_eval([1], sites=12, workdir=tmp_path)
    assert res.hardened_fp == 0
    for score in res.per_rule.values():
        assert score.fp == 0


def test_diff_reports_looser_and_stricter():
    old = parse_policy_string("script-src 'self' https://cdn.example.com/js/; object-src 'none'")
    new = parse_policy_string("script-src 'self' https: 'unsafe-inline'")
    d = diff_policies(old, new, "https://site.example.com")
    names = {c.directive for c in d.directives}
    assert "script-src-elem" in names and "object-src" in names
    assert any(p.label == "inline script, no nonce" for p in d.looser)
    assert any(p.kind == "object" for p in d.looser)
    back = diff_policies(new, old, "https://site.example.com")
    assert len(back.stricter) == len(d.looser)


def test_suggest_from_generated_har(tmp_path):
    generate(2, tmp_path, 2)
    s = suggest_policy(load_har(tmp_path / "site00.har"))
    assert "'strict-dynamic'" in s.policy and "object-src 'none'" in s.policy and "base-uri 'none'" in s.policy
    assert s.scripts_needing_nonce
    assert "frame-src" not in s.policy  # a second top-level page is not a frame


def test_cli_analyze_formats_write_to_tmp(tmp_path, capsys):
    generate(3, tmp_path / "gen", 3)
    har = tmp_path / "gen" / "site01.har"
    for fmt in ("text", "json", "sarif", "html"):
        out = tmp_path / "out" / f"r.{fmt}"
        assert main(["analyze", str(har), "--format", fmt, "-o", str(out), "--suggest"]) == 0
        body = out.read_text(encoding="utf-8")
        assert str(tmp_path) not in body
        assert "\\Users\\" not in body and "/home/" not in body
    err = capsys.readouterr().err
    assert str(tmp_path) not in err


def test_cli_policy_check_diff_conformance(capsys):
    assert main(["check", "--policy", "script-src 'self'", "--kind", "script", "--url",
                 "https://evil.example.net/x.js"]) == 1
    assert "Result: blocked" in capsys.readouterr().out
    assert main(["check", "--policy", "script-src 'nonce-abc' 'strict-dynamic'", "--kind", "script", "--url",
                 "https://x.example.net/a.js", "--not-parser-inserted", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["allowed"] is True
    assert main(["diff", "--old", "img-src 'self'", "--new", "img-src *"]) == 0
    assert "LOOSER" in capsys.readouterr().out
    assert main(["conformance"]) == 0
    assert main(["analyze", "--policy", "script-src *", "--fail-on", "high"]) == 1


def test_cli_rejects_unknown_kind():
    with pytest.raises(SystemExit):
        main(["check", "--policy", "default-src 'self'", "--kind", "teleport"])


@pytest.mark.parametrize(
    ("path", "absolute"),
    [("C:\\Users\\someone\\x.har", True), ("/home/someone/x.har", True), ("\\\\server\\share\\x.har", True),
     ("D:relative.har", True), ("captures/x.har", False), ("x.har", False)],
)
def test_absolute_paths_detected_on_both_platforms(path, absolute):
    assert is_absolute_any(path) is absolute
    shown = display_path(path)
    assert not is_absolute_any(shown)
    if absolute:
        assert shown == "x.har" or shown == "relative.har"


def _skipped(p: Path) -> bool:
    rel = p.relative_to(ROOT).parts
    return any((part.startswith(".") and part != ".github") or part.endswith(".egg-info") or part in ("build", "dist")
               for part in rel[:-1])


def test_no_em_dash_anywhere_in_repo():
    bad = chr(0x2014)
    hits = []
    for p in ROOT.rglob("*"):
        if p.is_file() and p.suffix in {".py", ".md", ".json", ".js", ".css", ".toml", ".yml", ".cjs", ".txt"} \
                and not _skipped(p) and bad in p.read_text(encoding="utf-8", errors="ignore"):
            hits.append(p.name)
    assert not hits
