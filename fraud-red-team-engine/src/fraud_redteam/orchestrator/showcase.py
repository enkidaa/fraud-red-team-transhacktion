"""One-command demo: each scenario runs offline against a baseline and a hardened ruleset, then the
two runs are compared. Fixed seeds, no network, so the numbers are the same on every machine."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from fraud_redteam.models import MetricSet
from fraud_redteam.orchestrator.runner import compare_runs, run_scenario

ROOT = Path(__file__).resolve().parents[3]


@dataclass(frozen=True)
class ShowcaseStep:
    title: str
    scenario: str  # path relative to the repository root
    baseline_rules: str
    hardened_rules: str


DEFAULT_STEPS: tuple[ShowcaseStep, ...] = (
    ShowcaseStep(
        "Classic fraud (card testing, velocity, geo, low-and-slow, BIN enumeration, synthetic identities)",
        "config/scenarios/demo.yaml", "config/fraud_rules.yaml", "config/fraud_rules_hardened.yaml",
    ),
    ShowcaseStep(
        "Agentic commerce (hijacked and prompt-injected AI agents, mandate drift, bots, honest AI assistants)",
        "config/scenarios/agentic.yaml", "config/fraud_rules_agentic.yaml", "config/fraud_rules_agentic_hardened.yaml",
    ),
)


@dataclass
class ShowcaseResult:
    step: ShowcaseStep
    run_a: str
    run_b: str
    before: MetricSet
    after: MetricSet
    closed: int
    new: int
    persistent: int
    compare_html: Path | None


async def run_showcase(
    runs_root: Path = Path("runs"), steps: tuple[ShowcaseStep, ...] = DEFAULT_STEPS
) -> list[ShowcaseResult]:
    results: list[ShowcaseResult] = []
    for step in steps:
        runs = []
        for rules in (step.baseline_rules, step.hardened_rules):
            r = await run_scenario(ROOT / step.scenario, runs_root=runs_root, offline=True, rules_override=ROOT / rules)
            if r.status == "failed" or r.metrics is None:
                raise RuntimeError(f"showcase run failed ({step.scenario}, {rules}): {r.error}")
            runs.append(r)
        cmp, paths = compare_runs(runs[0].run_id, runs[1].run_id, runs_root)
        counts = {s: sum(1 for i in cmp.findings if i.state == s) for s in ("closed", "new", "persistent")}
        results.append(ShowcaseResult(
            step=step, run_a=runs[0].run_id, run_b=runs[1].run_id, before=runs[0].metrics, after=runs[1].metrics,
            closed=counts["closed"], new=counts["new"], persistent=counts["persistent"], compare_html=paths.get("html"),
        ))
    return results


def _eur(minor: int) -> str:
    return f"EUR {minor / 100:,.2f}"


def summary_lines(results: list[ShowcaseResult]) -> list[str]:
    lines: list[str] = []
    for res in results:
        b, a = res.before, res.after
        lines += [
            f"== {res.step.title}",
            f"   scenario {res.step.scenario}: {res.step.baseline_rules} -> {res.step.hardened_rules}",
            f"   protection score      {b.protection_score:>6} -> {a.protection_score}",
            f"   fraud that got through {_eur(b.simulated_loss_minor):>14} -> {_eur(a.simulated_loss_minor)}",
            f"   good customers lost    {_eur(b.legit_blocked_amount_minor):>14} -> {_eur(a.legit_blocked_amount_minor)}",
            f"   detection rate         {(b.detection_rate or 0):>14.1%} -> {(a.detection_rate or 0):.1%}",
            f"   false positive rate    {(b.false_positive_rate or 0):>14.1%} -> {(a.false_positive_rate or 0):.1%}",
            f"   holes: {res.closed} closed, {res.new} new, {res.persistent} persistent",
            f"   runs: {res.run_a} -> {res.run_b}" + (f"   comparison: {res.compare_html}" if res.compare_html else ""),
        ]
    return lines
