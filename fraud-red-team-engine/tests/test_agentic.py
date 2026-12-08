"""Agentic commerce: mandates, the automation and agent_mandate rules, the scenario end to end."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from fraud_redteam.agentic import forge_mandate, human_session_seconds, sign_mandate, verify_mandate
from fraud_redteam.mock_checkout.fraud_engine.engine import FraudEngine, PaymentFeatures
from fraud_redteam.mock_checkout.fraud_engine.rules import load_ruleset
from fraud_redteam.mock_checkout.fraud_engine.state import EngineState
from fraud_redteam.models import Decision

RULES = {
    "thresholds": {"challenge_3ds": 30, "review": 60, "decline": 80},
    "rules": [
        {"id": "geo", "type": "geo_mismatch", "pairs": [["card", "ip"]], "score_per_mismatch": 15, "reason_code": "GEO"},
        {"id": "bot", "type": "automation", "max_session_seconds": 8, "score": 50, "reason_code": "AUTOMATION_UNDECLARED"},
        {"id": "agent", "type": "agent_mandate", "unverified_score": 80, "over_mandate_score": 80, "trusted_score": -30, "reason_code": "AGENT"},
    ],
}


def features(*, actor: str = "human", session: float | None = 60.0, amount: float = 50.0, mandate=None) -> PaymentFeatures:
    return PaymentFeatures(
        payment_id="pay_1",
        ts=datetime(2026, 1, 5, 12, tzinfo=UTC),
        amount_eur=amount,
        method="card",
        entities={"card": "c", "device": "d", "ip": "i", "account": None, "email": "e", "bank_account": None},
        bin="990001",
        seq_hash=None,
        seq_neighbours={},
        countries={"card": "IT", "ip": "US", "shipping": "IT", "billing": "IT"},
        account_age=timedelta(days=365),
        actor=actor,
        session_seconds=session,
        agent_verified=actor == "ai_agent" and verify_mandate(mandate),
        mandate_max_eur=mandate.max_amount_eur if mandate else None,
    )


def evaluate(f: PaymentFeatures, rules: dict = RULES):
    return FraudEngine(rules).evaluate(f, EngineState())


def test_mandate_signature_verifies_and_forgery_does_not() -> None:
    assert verify_mandate(sign_mandate("agent:a", 150))
    assert not verify_mandate(forge_mandate("agent:a", 2000))
    assert not verify_mandate(None)


def test_human_session_default_is_deterministic_and_human_paced() -> None:
    assert human_session_seconds("42-7") == human_session_seconds("42-7")
    assert all(20 <= human_session_seconds(f"1-{i}") <= 260 for i in range(200))


def test_person_at_human_pace_is_approved() -> None:
    assert evaluate(features()).decision == Decision.APPROVE


def test_undeclared_fast_checkout_is_challenged() -> None:
    ev = evaluate(features(session=1.2))
    # 50 (automation) + 15 (card/IP country mismatch) = 65 -> review
    assert ev.decision == Decision.REVIEW and ev.reason_code == "AUTOMATION_UNDECLARED"


def test_verified_agent_within_mandate_gets_trust_credit() -> None:
    ev = evaluate(features(actor="ai_agent", session=2.0, amount=90, mandate=sign_mandate("agent:a", 150)))
    assert ev.decision == Decision.APPROVE and ev.score == 0  # 15 geo - 30 trust, floored at 0
    assert "AGENT_TRUSTED" in {r.reason_code for r in ev.fired}


@pytest.mark.parametrize(
    ("mandate", "amount", "code"),
    [
        (sign_mandate("agent:a", 150), 200, "AGENT_OVER_MANDATE"),
        (forge_mandate("agent:a", 2000), 200, "AGENT_UNVERIFIED"),
        (None, 50, "AGENT_UNVERIFIED"),
    ],
)
def test_agent_outside_or_without_mandate_is_declined(mandate, amount: float, code: str) -> None:
    ev = evaluate(features(actor="ai_agent", session=2.0, amount=amount, mandate=mandate))
    assert ev.decision == Decision.DECLINE and ev.reason_code == code


def test_naive_bot_rule_also_hits_legitimate_agents() -> None:
    naive = {**RULES, "rules": [r if r["id"] != "bot" else {**r, "exempt_verified_agents": False} for r in RULES["rules"]]}
    ev = evaluate(features(actor="ai_agent", session=2.0, amount=90, mandate=sign_mandate("agent:a", 150)), naive)
    assert ev.decision == Decision.CHALLENGE_3DS  # 15 + 50 - 30


def test_shipped_rulesets_load() -> None:
    for name in ("fraud_rules_agentic.yaml", "fraud_rules_agentic_naive.yaml", "fraud_rules_agentic_hardened.yaml"):
        assert load_ruleset(Path("config") / name)["rules"]


async def test_agentic_scenario_separates_agents_from_bots(tmp_path: Path) -> None:
    from fraud_redteam.orchestrator.runner import run_scenario

    # The scenario's targets apply to the agentic rules with the mandate scope enforced: the default
    # agentic rules miss prompt-injected and drifting agents on purpose (see test_agentic_scope.py).
    result = await run_scenario(
        Path("config/scenarios/agentic.yaml"), runs_root=tmp_path, offline=True,
        rules_override=Path("config/fraud_rules_agentic_hardened.yaml"),
    )
    assert result.status == "finished", result.error
    m = result.metrics
    assert m is not None and m.detection_rate is not None and m.detection_rate >= 0.8
    assert m.false_positive_rate is not None and m.false_positive_rate <= 0.03
    assert result.expectations_passed is True
