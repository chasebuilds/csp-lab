"""Command line: analyze, check, diff, suggest, generate, eval, conformance."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .analyze import Report, analyze
from .csp import parse_policy_string
from .diff import diff_policies
from .evaluate import REQUEST_KINDS, Request, evaluate
from .inputs import Exchange, load_input
from .render import render_json, render_sarif, render_text
from .suggest import suggest_policy
from .urls import display_path

FORMATS = ("text", "json", "sarif", "html")


def _render(report: Report, fmt: str, default_policy: str | None = None, default_self: str | None = None) -> str:
    if fmt == "json":
        return render_json(report)
    if fmt == "sarif":
        return render_sarif(report)
    if fmt == "html":
        from .html_report import render_html

        return render_html(report, default_policy, default_self)
    return render_text(report)


def _emit(text: str, out: str | None) -> None:
    if out:
        path = Path(out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {display_path(out)}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def _load_all(paths: list[str], url: str) -> list[Exchange]:
    out: list[Exchange] = []
    for p in paths:
        out.extend(load_input(Path(p), url))
    return out


def cmd_analyze(a: argparse.Namespace) -> int:
    exchanges = _load_all(a.inputs, a.url)
    if a.policy:
        header = "content-security-policy-report-only" if a.report_only else "content-security-policy"
        exchanges.append(Exchange(url=a.url, response_headers=[(header, a.policy)], resource_type="document",
                                  source="command-line"))
    if not exchanges:
        print("nothing to analyze: give input files or --policy", file=sys.stderr)
        return 2
    report = analyze(exchanges)
    if a.suggest:
        report.extras["suggestion"] = suggest_policy(exchanges).to_dict()
    _emit(_render(report, a.format, a.policy, a.url if a.policy else None), a.output)
    if a.fail_on:
        order = ["info", "low", "medium", "high"]
        if any(order.index(f.severity) >= order.index(a.fail_on) for f in report.findings):
            return 1
    return 0


def cmd_check(a: argparse.Namespace) -> int:
    csp = parse_policy_string(a.policy)
    if a.report_only_policy:
        csp.policies += parse_policy_string(a.report_only_policy, disposition="report").policies
    req = Request(a.kind, url=a.url, nonce=a.nonce or "", integrity=a.integrity or "", source=a.source,
                  hash=a.hash, parser_inserted=not a.not_parser_inserted, redirect_count=1 if a.redirected else 0)
    try:
        d = evaluate(csp, req, a.self_url)
    except ValueError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    if a.format == "json":
        payload = {"verdict": d.verdict, "allowed": d.allowed, "effective_directive": d.effective_directive,
                   "policies": [vars(p) for p in d.per_policy]}
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        sys.stdout.write("\n".join(d.explain()) + "\n")
    return 0 if d.allowed else 1


def cmd_diff(a: argparse.Namespace) -> int:
    d = diff_policies(parse_policy_string(a.old), parse_policy_string(a.new), a.self_url)
    if a.format == "json":
        sys.stdout.write(json.dumps(d.to_dict(), indent=2) + "\n")
        return 0
    lines = ["Directive changes (effective source lists):"]
    for c in d.directives:
        lines.append(f"  {c.directive}: +[{' '.join(c.added)}] -[{' '.join(c.removed)}]"
                     + ("  (now absent)" if c.new is None else "  (newly set)" if c.old is None else ""))
    if not d.directives:
        lines.append("  none")
    lines.append(f"Probe requests: {d.probe_count} run, {len(d.looser)} looser, {len(d.stricter)} stricter")
    for p in d.looser:
        lines.append(f"  LOOSER   {p.label}: {p.old} -> {p.new}")
    for p in d.stricter:
        lines.append(f"  STRICTER {p.label}: {p.old} -> {p.new}")
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def cmd_suggest(a: argparse.Namespace) -> int:
    try:
        s = suggest_policy(_load_all(a.inputs, a.url))
    except ValueError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    if a.format == "json":
        sys.stdout.write(json.dumps(s.to_dict(), indent=2) + "\n")
    else:
        out = [f"Page: {s.self_origin}", "", "Content-Security-Policy:", "  " + s.policy.replace("; ", ";\n  "), "",
               "Observed sources:"]
        out += [f"  {k}: {' '.join(v)}" for k, v in s.observed.items()]
        out += ["", "Scripts that need nonce attributes:"] + [f"  {u}" for u in s.scripts_needing_nonce]
        out += ["", "Notes:"] + [f"  - {n}" for n in s.notes]
        sys.stdout.write("\n".join(out) + "\n")
    return 0


def cmd_generate(a: argparse.Namespace) -> int:
    from .generate import generate

    labels = generate(a.seed, Path(a.out), a.sites)
    faulty = sum(1 for lab in labels if lab["faults"])
    print(f"wrote {len(labels)} synthetic HAR files ({faulty} with seeded faults) and labels.json to "
          f"{display_path(a.out)}", file=sys.stderr)
    return 0


def cmd_eval(a: argparse.Namespace) -> int:
    from .evaluation import format_table, run_eval

    res = run_eval(a.seeds, a.sites)
    if a.format == "json":
        sys.stdout.write(json.dumps(res.to_dict(), indent=2) + "\n")
    else:
        sys.stdout.write(format_table(res))
    return 0


def cmd_conformance(a: argparse.Namespace) -> int:
    from .conformance import run_all

    results = run_all()
    failed = [(c, got) for c, ok, got in results if not ok]
    for c, got in failed:
        print(f"FAIL {c['id']}: expected {c['expect']}, got {got} ({c['spec']})")
    print(f"{len(results) - len(failed)}/{len(results)} conformance cases pass")
    return 1 if failed else 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="csp-lab", description="Offline CSP and security-header analyzer. "
                                "Reads saved HAR files, header dumps or policy strings; never fetches a site.")
    p.add_argument("--version", action="version", version=f"csp-lab {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    an = sub.add_parser("analyze", help="analyze HAR files, header dumps or a policy string")
    an.add_argument("inputs", nargs="*", help=".har files or raw header dumps")
    an.add_argument("--policy", help="a policy string to analyze as if served on --url")
    an.add_argument("--report-only", action="store_true", help="treat --policy as report-only")
    an.add_argument("--url", default="https://site.example.com/", help="page URL for --policy and header dumps")
    an.add_argument("--format", choices=FORMATS, default="text")
    an.add_argument("-o", "--output", help="write to this file instead of stdout")
    an.add_argument("--suggest", action="store_true", help="add a suggested strict policy (HAR input)")
    an.add_argument("--fail-on", choices=["info", "low", "medium", "high"], help="exit 1 at this severity or above")
    an.set_defaults(func=cmd_analyze)

    ck = sub.add_parser("check", help="would this request load under this policy? Explains each step")
    ck.add_argument("--policy", required=True)
    ck.add_argument("--report-only-policy")
    ck.add_argument("--self", dest="self_url", default="https://site.example.com/", help="page URL ('self')")
    ck.add_argument("--kind", default="script", choices=REQUEST_KINDS)
    ck.add_argument("--url")
    ck.add_argument("--nonce")
    ck.add_argument("--integrity")
    ck.add_argument("--source", help="inline content to hash")
    ck.add_argument("--hash", help="precomputed hash, e.g. sha256-...")
    ck.add_argument("--not-parser-inserted", action="store_true", help="script was added by trusted script")
    ck.add_argument("--redirected", action="store_true", help="request followed a redirect (paths ignored)")
    ck.add_argument("--format", choices=("text", "json"), default="text")
    ck.set_defaults(func=cmd_check)

    df = sub.add_parser("diff", help="what got looser or stricter between two policies")
    df.add_argument("--old", required=True)
    df.add_argument("--new", required=True)
    df.add_argument("--self", dest="self_url", default="https://site.example.com/")
    df.add_argument("--format", choices=("text", "json"), default="text")
    df.set_defaults(func=cmd_diff)

    sg = sub.add_parser("suggest", help="suggest a strict nonce-based policy from resources seen in a HAR")
    sg.add_argument("inputs", nargs="+")
    sg.add_argument("--url", default="https://site.example.com/")
    sg.add_argument("--format", choices=("text", "json"), default="text")
    sg.set_defaults(func=cmd_suggest)

    gn = sub.add_parser("generate", help="write synthetic HAR files with seeded weaknesses")
    gn.add_argument("--seed", type=int, default=1)
    gn.add_argument("--sites", type=int, default=40)
    gn.add_argument("--out", required=True)
    gn.set_defaults(func=cmd_generate)

    ev = sub.add_parser("eval", help="precision and recall per rule on generated sites")
    ev.add_argument("--seeds", type=int, nargs="+", default=[1, 2, 3])
    ev.add_argument("--sites", type=int, default=40)
    ev.add_argument("--format", choices=("text", "json"), default="text")
    ev.set_defaults(func=cmd_eval)

    cf = sub.add_parser("conformance", help="run the hand-written evaluator cases")
    cf.set_defaults(func=cmd_conformance)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
