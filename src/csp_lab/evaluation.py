"""Score the analyzer against generated sites: precision and recall per rule.

Synthetic data, one author for generator and analyzer: the scores only show that each check
fires on the faults it was written for. They say nothing about real-world accuracy.
"""

from __future__ import annotations

import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .analyze import analyze
from .generate import generate
from .inputs import load_har


@dataclass
class RuleScore:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float | None:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else None

    @property
    def recall(self) -> float | None:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else None


@dataclass
class EvalResult:
    seeds: list[int]
    sites: int = 0
    hardened_sites: int = 0
    hardened_fp: int = 0
    hardened_fp_rules: dict[str, int] = field(default_factory=dict)
    per_rule: dict[str, RuleScore] = field(default_factory=dict)
    per_seed: dict[int, dict[str, RuleScore]] = field(default_factory=dict)

    def to_dict(self) -> dict:
        def fmt(s: RuleScore) -> dict:
            return {"tp": s.tp, "fp": s.fp, "fn": s.fn, "precision": s.precision, "recall": s.recall}

        return {
            "seeds": self.seeds, "sites": self.sites, "hardened_sites": self.hardened_sites,
            "hardened_false_positives": self.hardened_fp, "hardened_fp_rules": self.hardened_fp_rules,
            "per_rule": {k: fmt(v) for k, v in sorted(self.per_rule.items())},
            "per_seed": {str(seed): {k: fmt(v) for k, v in sorted(rules.items())}
                         for seed, rules in self.per_seed.items()},
            "note": "Synthetic data; generator and analyzer share one author. Scores show checks fire on "
                    "known injected faults, not real-world accuracy.",
        }


def run_eval(seeds: list[int], sites: int = 40, workdir: Path | None = None) -> EvalResult:
    result = EvalResult(seeds=list(seeds))
    total: dict[str, RuleScore] = defaultdict(RuleScore)
    with tempfile.TemporaryDirectory(dir=workdir) as tmp:
        for seed in seeds:
            out = Path(tmp) / f"seed{seed}"
            labels = generate(seed, out, sites)
            per: dict[str, RuleScore] = defaultdict(RuleScore)
            for lab in labels:
                fired = {f.rule_id for f in analyze(load_har(out / lab["file"])).findings}
                expected = set(lab["expected"])
                result.sites += 1
                if not lab["faults"]:
                    result.hardened_sites += 1
                    result.hardened_fp += len(fired)
                    for r in fired:
                        result.hardened_fp_rules[r] = result.hardened_fp_rules.get(r, 0) + 1
                for r in fired | expected:
                    for bucket in (per, total):
                        if r in fired and r in expected:
                            bucket[r].tp += 1
                        elif r in fired:
                            bucket[r].fp += 1
                        else:
                            bucket[r].fn += 1
            result.per_seed[seed] = dict(per)
    result.per_rule = dict(total)
    return result


def format_table(res: EvalResult) -> str:
    def pct(x: float | None) -> str:
        return "n/a" if x is None else f"{x:.2f}"

    lines = [
        f"Seeds {', '.join(map(str, res.seeds))}: {res.sites} synthetic sites, {res.hardened_sites} hardened.",
        f"Findings on hardened sites (false positives): {res.hardened_fp}",
        "",
        "| Rule | TP | FP | FN | Precision | Recall |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for rule, s in sorted(res.per_rule.items()):
        lines.append(f"| {rule} | {s.tp} | {s.fp} | {s.fn} | {pct(s.precision)} | {pct(s.recall)} |")
    return "\n".join(lines) + "\n"
