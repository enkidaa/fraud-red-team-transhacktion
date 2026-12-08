"""The one-command showcase: baseline vs hardened, compared, offline."""

from __future__ import annotations

from pathlib import Path

from fraud_redteam.orchestrator.showcase import DEFAULT_STEPS, ROOT, ShowcaseStep, run_showcase, summary_lines


def test_default_steps_point_to_existing_files() -> None:
    for step in DEFAULT_STEPS:
        for rel in (step.scenario, step.baseline_rules, step.hardened_rules):
            assert (ROOT / rel).is_file(), rel


async def test_showcase_on_smoke_runs_and_summarises(tmp_path: Path) -> None:
    step = ShowcaseStep("smoke", "config/scenarios/smoke.yaml", "config/fraud_rules.yaml", "config/fraud_rules_hardened.yaml")
    results = await run_showcase(tmp_path, (step,))
    assert len(results) == 1
    res = results[0]
    assert res.before.protection_score is not None and res.after.protection_score is not None
    assert res.compare_html is not None and Path(res.compare_html).is_file()
    text = "\n".join(summary_lines(results))
    assert "protection score" in text and "holes:" in text and res.run_a in text
