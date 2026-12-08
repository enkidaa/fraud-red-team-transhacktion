"""Mandate scope (allowed sellers, daily cap) and the agentic attackers that exploit it."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from fraud_redteam.agentic import sign_mandate, verify_mandate
from fraud_redteam.agents.base import get_agent_class, load_all_agents
from fraud_redteam.analysis.findings import AGENTIC_GAPS, load_countermeasures
from fraud_redteam.mock_checkout.fraud_engine.engine import FiredRule, FraudEngine, PaymentFeatures
from fraud_redteam.mock_checkout.fraud_engine.rules import AgentMandateRule
from fraud_redteam.mock_checkout.fraud_engine.state import Attempt, EngineState
from fraud_redteam.orchestrator import runner
from fraud_redteam.models import Mandate

ROOT = Path(__file__).resolve().parents[1]
T0 = datetime(2026, 1, 5, 12, tzinfo=UTC)
ALLOWED = ("books:paper-house", "groceries:fresh-market")


def test_scope_is_signed_and_legacy_signatures_unchanged() -> None:
    plain = sign_mandate("agent:a", 150)
    scoped = sign_mandate("agent:a", 150, daily_cap_eur=300, allowed_merchants=ALLOWED)
    assert verify_mandate(plain) and verify_mandate(scoped)
    assert plain.signature != scoped.signature
    widened = Mandate(**{**scoped.model_dump(), "allowed_merchants": ALLOWED + ("crypto:x",)})
    assert not verify_mandate(widened)  # editing the scope breaks the signature
    raised_cap = Mandate(**{**scoped.model_dump(), "daily_cap_eur": 3000})
    assert not verify_mandate(raised_cap)


def _features(pid: str, amount: float, merchant: str | None, ts: datetime, mandate: Mandate) -> PaymentFeatures:
    return PaymentFeatures(
        payment_id=pid, ts=ts, amount_eur=amount, method="card",
        entities={"card": "c", "device": "d", "ip": "i", "account": None, "email": None, "bank_account": None,
                  "agent": mandate.agent_id},
        bin=None, seq_hash=None, seq_neighbours={}, countries={}, account_age=timedelta(days=300),
        actor="ai_agent", session_seconds=2.0, agent_verified=verify_mandate(mandate),
        mandate_max_eur=mandate.max_amount_eur, merchant_id=merchant,
        mandate_daily_cap_eur=mandate.daily_cap_eur, mandate_allowed_merchants=mandate.allowed_merchants,
    )


def _engine(out_of_scope: float, daily: float) -> FraudEngine:
    return FraudEngine({
        "version": 1, "name": "t", "thresholds": {"challenge_3ds": 30, "review": 60, "decline": 80},
        "rules": [{"id": "agent_mandate", "type": "agent_mandate", "unverified_score": 80, "over_mandate_score": 80,
                   "trusted_score": -30, "out_of_scope_score": out_of_scope, "daily_cap_score": daily,
                   "reason_code": "AGENT"}],
    })


def test_unapproved_seller_passes_weak_rules_and_is_declined_with_scope() -> None:
    m = sign_mandate("agent:a", 150, daily_cap_eur=300, allowed_merchants=ALLOWED)
    f = _features("p1", 90, "marketplace:quick-deals", T0, m)
    assert _engine(0, 0).evaluate(f, EngineState()).decision.value == "approve"
    ev = _engine(80, 80).evaluate(f, EngineState())
    assert ev.decision.value == "decline" and ev.reason_code == "AGENT_OUT_OF_SCOPE"


def test_daily_cap_counts_only_approved_spend_in_24h() -> None:
    m = sign_mandate("agent:a", 150, daily_cap_eur=300, allowed_merchants=ALLOWED)
    state = EngineState()
    for i, (hours_ago, amount, outcome) in enumerate([(30, 140, "approved"), (5, 140, "approved"), (3, 140, "declined"), (2, 100, "approved")]):
        state.record(Attempt(payment_id=f"old{i}", ts=T0 - timedelta(hours=hours_ago), amount_eur=amount, method="card",
                             entities={"agent": m.agent_id}, seq_hash=None, outcome=outcome))
    ok = _features("p2", 50, ALLOWED[0], T0, m)  # 140 + 100 + 50 = 290 <= 300
    over = _features("p3", 70, ALLOWED[0], T0, m)  # 310 > 300
    engine = _engine(80, 80)
    assert engine.evaluate(ok, state).decision.value == "approve"
    ev = engine.evaluate(over, state)
    assert ev.decision.value == "decline" and ev.reason_code == "AGENT_DAILY_CAP"


def test_new_agents_registered_with_countermeasures() -> None:
    load_all_agents()
    for name in ("agent_prompt_injection", "agent_mandate_drift"):
        cls = get_agent_class(name)
        assert cls.is_fraud and cls.persona and cls.strategy
    catalog = load_countermeasures()
    for gap in AGENTIC_GAPS.values():
        entry = catalog[gap]
        assert entry["countermeasure"].strip() and entry["radar_rule"] and entry["obp_control"]


@pytest.mark.parametrize(("rules", "max_loss_eur", "hole_expected"), [
    ("config/fraud_rules_agentic.yaml", None, True),
    ("config/fraud_rules_agentic_hardened.yaml", 1000, False),
])
async def test_agentic_scenario_holes_open_then_closed(tmp_path: Path, rules: str, max_loss_eur: float | None, hole_expected: bool) -> None:
    result = await runner.run_scenario(
        ROOT / "config/scenarios/agentic.yaml", runs_root=tmp_path, rules_override=ROOT / rules, offline=True,
    )
    assert result.status == "finished", result.error
    report = runner.rebuild_report(result.run_id, tmp_path)[0]
    gaps = {f.finding_key.split(":", 1)[-1] for f in report.findings if f.scenario == "agent_prompt_injection"}
    assert ("agent_unapproved_seller" in gaps) is hole_expected
    if max_loss_eur is not None:
        assert report.metrics_overall.simulated_loss_minor <= max_loss_eur * 100
    fp = report.metrics_overall.false_positive_rate or 0
    assert fp < 0.02  # honest AI assistants with scoped mandates are not blocked
