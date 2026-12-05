"""Run the hand-written evaluator conformance cases."""

from __future__ import annotations

import json
from importlib import resources

from .csp import CSPList, parse_policy_string
from .evaluate import Request, evaluate


def load_cases() -> list[dict]:
    text = resources.files("csp_lab").joinpath("data/conformance.json").read_text(encoding="utf-8")
    return json.loads(text)["cases"]


def case_csp(case: dict) -> CSPList:
    csp = parse_policy_string(case["policy"])
    if case.get("report_only"):
        csp.policies += parse_policy_string(case["report_only"], disposition="report").policies
    return csp


def run_case(case: dict) -> tuple[bool, str]:
    decision = evaluate(case_csp(case), Request(**case["request"]), case["self"])
    got = "blocked" if not decision.allowed else "allowed"
    return got == case["expect"], got


def run_all() -> list[tuple[dict, bool, str]]:
    return [(c, *run_case(c)) for c in load_cases()]
