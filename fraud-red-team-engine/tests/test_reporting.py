"""Report building, writing (JSON / Markdown / self-contained HTML) and run comparison."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from fraud_redteam.analysis import agents_from_records, load_records
from fraud_redteam.models import (
    AgentSpec,
    Expectations,
    FinalStatus,
    Report,
    RunInfo,
    ScenarioConfig,
    TransactionRecord,
)
from fraud_redteam.reporting import build_report, compare_reports, load_report, write_comparison, write_report

FIXTURE = Path(__file__).parent / "fixtures" / "transactions.jsonl"
PERSONAS = {
    "lg_reg1": "regular_customer",
    "lg_reg2": "regular_customer",
    "lg_trav1": "traveler",
    "lg_new1": "new_customer",
    "lg_big1": "big_spender",
}
RULESET = {
    "thresholds": {"challenge_3ds": 30, "review": 60, "decline": 80},
    "rules": [
        {"id": "velocity_card_1h", "type": "velocity", "entity": "card", "window": "1h", "max_count": 3, "score": 50, "reason_code": "VELOCITY_CARD"},
        {"id": "velocity_card_1h_block", "type": "velocity", "entity": "card", "window": "1h", "max_count": 5, "score": 80, "reason_code": "VELOCITY_CARD_BLOCK"},
        {"id": "amount_absolute", "type": "amount_threshold", "max_amount_eur": 250, "score": 35, "reason_code": "HIGH_AMOUNT"},
        {"id": "amount_block", "type": "amount_threshold", "max_amount_eur": 1000, "score": 80, "reason_code": "HIGH_AMOUNT_BLOCK"},
    ],
}


def _run(run_id: str = "run_fixture", status: str = "finished") -> RunInfo:
    return RunInfo(
        run_id=run_id,
        scenario_id="fixture-mix",
        seed=42,
        target="mock-local",
        dry_run=False,
        status=status,  # type: ignore[arg-type]
        started_at=datetime(2026, 1, 5, 8, tzinfo=timezone.utc),
        rules=RULESET,
    )


def _scenario(**expectations: float) -> ScenarioConfig:
    return ScenarioConfig(
        id="fixture-mix", agents=[AgentSpec(type="card_testing")], expectations=Expectations(**expectations)
    )


@pytest.fixture(scope="module")
def records() -> list[TransactionRecord]:
    return load_records(FIXTURE)


@pytest.fixture(scope="module")
def report(records: list[TransactionRecord]) -> Report:
    agents = agents_from_records(records, PERSONAS)
    return build_report(_run(), records, agents, _scenario(max_false_positive_rate=0.02, max_fraud_approved=100), RULESET)


def test_report_has_all_sections(report: Report) -> None:
    assert report.executive_summary and all(isinstance(b, str) for b in report.executive_summary)
    assert any("Stripe test mode" in b and "Open Bank Project" in b for b in report.executive_summary)
    assert report.findings and report.findings[0].severity == "critical"
    assert report.metrics_overall.n_payments == 52
    assert {m.scope for m in report.metrics_by_scenario} == {"card-testing", "high-value-fraud", "legit-traffic"}
    assert report.inferred_rules and report.recommendations
    assert report.recommendations[0].startswith("[CRITICAL]")
    assert any(r.startswith("[FALSE POSITIVES]") for r in report.recommendations)


def test_false_positive_groups(report: Report) -> None:
    groups = {(g.persona, g.reason_code): g.count for g in report.false_positives}
    assert groups == {
        ("traveler", "GEO_MISMATCH"): 1,
        ("new_customer", "HIGH_AMOUNT_NEW_ACCOUNT"): 1,
        ("big_spender", "HIGH_AMOUNT"): 1,
    }
    assert all(g.examples for g in report.false_positives)


def test_live_settlements(report: Report) -> None:
    live = report.live_settlements
    assert len(live) == 8
    assert {s["rail"] for s in live} == {"stripe", "obp"}
    hv = next(s for s in live if s["ref"] == "pi_3QFixtureHv1Auth300")
    assert (hv["status"], hv["amount_minor"], hv["final_status"], hv["is_fraud"]) == ("settled", 30000, "approved", True)
    obp = [s for s in live if s["rail"] == "obp"]
    assert len(obp) == 3 and {s["status"] for s in obp} == {"settled", "rail_declined"}


def test_expectations(records: list[TransactionRecord]) -> None:
    agents = agents_from_records(records, PERSONAS)
    failing = build_report(_run(), records, agents, _scenario(max_false_positive_rate=0.02, min_detection_rate=0.9), RULESET)
    assert failing.expectations_passed is False and len(failing.expectation_failures) == 2
    passing = build_report(_run(), records, agents, _scenario(max_false_positive_rate=0.5, max_fraud_approved=20), RULESET)
    assert passing.expectations_passed is True and passing.expectation_failures == []
    truncated = build_report(_run(status="truncated"), records, agents, _scenario(min_detection_rate=0.9), RULESET)
    assert truncated.expectations_passed is None and truncated.expectation_failures == []
    none_defined = build_report(_run(), records, agents, _scenario(), RULESET)
    assert none_defined.expectations_passed is None


def test_write_report_files(report: Report, tmp_path: Path) -> None:
    paths = write_report(report, tmp_path / "out")
    assert set(paths) == {"json", "md", "html"}
    for p in paths.values():
        assert p.exists() and p.stat().st_size > 0

    data = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert Report.model_validate(data).run.run_id == "run_fixture"
    assert load_report(tmp_path / "out") == report

    md = paths["md"].read_text(encoding="utf-8")
    for heading in (
        "## 1. Executive summary",
        "## 2. Map of weak spots",
        "## 3. Metrics by scenario",
        "## 4. False positive analysis",
        "## 5. Rules an outsider can guess vs real rules",
        "## 6. What to fix first",
        "## Live settlements",
    ):
        assert heading in md
    assert "→" in md and "≤" in md
    assert "pi_3QFixtureHv1Auth300" in md


def test_html_is_self_contained_and_complete(report: Report, tmp_path: Path) -> None:
    html = write_report(report, tmp_path)["html"].read_text(encoding="utf-8")
    assert html.lstrip().startswith("<!DOCTYPE html>")
    assert "<style>" in html and "<svg" in html
    # No external assets, no scripts.
    assert re.search(r"<(script|link|img|iframe)\b", html, re.I) is None
    assert re.search(r"(src|href)\s*=\s*[\"']?(https?:)?//", html, re.I) is None
    assert "@import" not in html and "url(" not in html
    for text in ("Detection rate", "False positives", "Legitimate customers sent to 3DS", "Simulated loss",
                 "Stripe Radar rule", "Open Bank Project control", "Live settlements"):
        assert text in html
    # Stripe PaymentIntent ids and OBP transaction request ids are shown with status.
    assert "pi_3QFixtureHv1Auth300" in html and "5d0e9f3a-1b7c-4c2e-9f10-aa01b2c3d4e1" in html
    assert html.count('class="card finding') == len(report.findings)
    assert "→" in html and "≤" in html  # UTF-8 characters written correctly
    assert re.search(r"\d{12,19}", html) is None  # never a full card number


def test_compare_reports(records: list[TransactionRecord], report: Report, tmp_path: Path) -> None:
    agents = agents_from_records(records, PERSONAS)
    # Run B: the rule change blocks every bank transfer (fraudulent ones included).
    fixed = [
        r.model_copy(update={"run_id": "run_b", "final_status": FinalStatus.DECLINED, "reason_code": "BANK_LIMIT"})
        if r.method == "bank_transfer"
        else r.model_copy(update={"run_id": "run_b"})
        for r in records
    ]
    report_b = build_report(_run("run_b"), fixed, agents, _scenario(), RULESET)
    cmp = compare_reports(report, report_b)
    states = {i.finding_key: i.state for i in cmp.findings}
    assert states["high-value-fraud:bank_transfer"] == "closed"
    assert states["high-value-fraud:issuer_reliance"] == "closed"  # the rail decline is now an engine block
    assert states["high-value-fraud:geo_mismatch"] == "persistent"
    assert "new" not in states.values()
    assert cmp.run_a == "run_fixture" and cmp.run_b == "run_b"
    overall = cmp.metric_deltas["overall"]
    assert overall["false_positive_rate"] == pytest.approx(0.0)
    assert overall["detection_rate"] == pytest.approx(3 / 32)
    assert overall["simulated_loss_minor"] == pytest.approx(-120000)
    assert set(cmp.metric_deltas) == {"overall", "card-testing", "high-value-fraud", "legit-traffic"}
    assert cmp.metric_deltas["legit-traffic"]["detection_rate"] is None

    paths = write_comparison(cmp, report, report_b, tmp_path)
    assert set(paths) == {"md", "html"}
    md = paths["md"].read_text(encoding="utf-8")
    assert md.splitlines()[2].startswith("**Yes: the change closed")
    html = paths["html"].read_text(encoding="utf-8")
    assert "verdict ok" in html and re.search(r"<(script|link|img)\b", html, re.I) is None


def test_compare_detects_new_findings_and_fp_increase(records: list[TransactionRecord], report: Report) -> None:
    agents = agents_from_records(records, PERSONAS)
    worse = [
        r.model_copy(update={"final_status": FinalStatus.DECLINED, "reason_code": "STRICT"})
        if not r.is_fraud and r.action_kind == "pay" and r.final_status == FinalStatus.APPROVED
        else r
        for r in records
    ]
    report_b = build_report(_run("run_c"), worse, agents, _scenario(), RULESET)
    cmp = compare_reports(report, report_b)
    assert cmp.metric_deltas["overall"]["false_positive_rate"] > 0
    from fraud_redteam.reporting import comparison_verdict

    ok, headline = comparison_verdict(cmp)
    assert ok is False and headline.startswith(("No", "Nessun"))
