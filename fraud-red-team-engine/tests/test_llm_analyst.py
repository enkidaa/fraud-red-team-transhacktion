"""Claude analyst: rule conversion and validation, input building, refusal handling (fake client, no network)."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from fraud_redteam.analysis import llm_analyst as la


def proposal(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "card velocity 1h",
        "type": "velocity",
        "targets_findings": ["velocity_abuse:attempts_per_card"],
        "entity": "card",
        "distinct": None,
        "window": "1h",
        "max_count": 2,
        "max_distinct": None,
        "max_amount_eur": None,
        "pairs": None,
        "min_attempts": None,
        "max_rate": None,
        "min_run": None,
        "score": 30,
        "methods": None,
        "when_amount_lt_eur": None,
        "when_amount_gte_eur": None,
        "when_account_age_lt": None,
        "reason_code": "AI_VELOCITY_CARD",
        "false_positive_risk": "low",
        "rationale": "No legitimate profile pays three times an hour with one card.",
    }
    base.update(overrides)
    return base


def report() -> dict[str, Any]:
    return {
        "run": {
            "run_id": "r1",
            "scenario_id": "demo",
            "scenario": {
                "simulated_duration": "7d",
                "agents": [
                    {"type": "velocity_abuse", "count": 1, "params": {}},
                    {"type": "benign_regular", "count": 3, "params": {"purchases_per_week": [3, 10]}},
                ],
            },
            "rules": {
                "version": 1,
                "name": "baseline",
                "thresholds": {"challenge_3ds": 30, "review": 60, "decline": 80},
                "rules": [
                    {"id": "velocity_card_1h", "type": "velocity", "entity": "card", "window": "1h", "max_count": 5, "score": 50, "reason_code": "VELOCITY_CARD"}
                ],
            },
        },
        "findings": [
            {
                "finding_key": "velocity_abuse:attempts_per_card",
                "title": "Fino a 5 tentativi per carta in 1h non bloccati",
                "severity": "high",
                "scenario": "velocity_abuse",
                "description": "...",
                "conditions": [],
                "impact_minor": 79774,
                "countermeasure": "...",
            }
        ],
        "metrics_overall": {"scope": "overall", "n_payments": 10, "n_fraud": 5, "n_legit": 5, "detection_rate": 0.5, "false_positive_rate": 0.0, "legit_challenge_rate": 0.0, "fraud_approved_count": 2, "simulated_loss_minor": 1000},
        "metrics_by_scenario": [],
        "false_positives": [],
    }


class FakeMessages:
    def __init__(self, response: Any) -> None:
        self.response = response
        self.calls: list[dict[str, Any]] = []

    async def create(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        return self.response


def fake_client(text: str | None, stop_reason: str = "end_turn") -> Any:
    content = [] if text is None else [SimpleNamespace(type="text", text=text)]
    resp = SimpleNamespace(content=content, stop_reason=stop_reason, usage=SimpleNamespace(input_tokens=100, output_tokens=50), stop_details=SimpleNamespace(category="cyber"))
    return SimpleNamespace(messages=FakeMessages(resp))


def output(*rules: dict[str, Any]) -> str:
    return json.dumps(
        {
            "summary": "Il motore lascia passare 5 tentativi per carta.",
            "findings": [{"finding_key": "velocity_abuse:attempts_per_card", "why_it_passes": "x", "fix": "y"}],
            "proposed_rules": list(rules),
            "residual_risks": ["low-and-slow"],
        }
    )


def test_to_rule_velocity_is_valid_and_prefixed() -> None:
    rule = la.to_rule(la.RuleProposal.model_validate(proposal()), {"velocity_card_1h"})
    assert rule["id"] == "ai_card_velocity_1h"
    assert rule == {**rule, "type": "velocity", "entity": "card", "window": "1h", "max_count": 2, "score": 30}


def test_to_rule_geo_pairs_and_when() -> None:
    p = proposal(id="geo", type="geo_mismatch", entity=None, window=None, max_count=None, pairs=["card-shipping"], when_account_age_lt="30d")
    rule = la.to_rule(la.RuleProposal.model_validate(p), set())
    assert rule["pairs"] == [["card", "shipping"]] and rule["score_per_mismatch"] == 30
    assert rule["when"] == {"account_age_lt": "30d"}


def test_to_rule_rejects_missing_fields_and_dedupes_ids() -> None:
    with pytest.raises(ValueError):
        la.to_rule(la.RuleProposal.model_validate(proposal(max_count=None)), set())
    taken = {"ai_card_velocity_1h"}
    assert la.to_rule(la.RuleProposal.model_validate(proposal()), taken)["id"] == "ai_card_velocity_1h_2"


def test_build_input_keeps_findings_profiles_and_ruleset() -> None:
    data = la.build_input(report())
    assert data["findings"][0]["impact_eur"] == 797.74
    assert data["legitimate_customer_profiles"] == [{"type": "benign_regular", "count": 3, "params": {"purchases_per_week": [3, 10]}}]
    assert data["current_ruleset"]["rules"][0]["id"] == "velocity_card_1h"
    assert data["metrics_overall"]["detection_rate"] == "50.0%"


async def test_analyze_report_accepts_valid_and_reports_invalid_rules() -> None:
    client = fake_client(output(proposal(), proposal(id="broken", entity=None)))
    result = await la.analyze_report(report(), client=client)
    assert [r["id"] for r in result.accepted_rules] == ["ai_card_velocity_1h"]
    assert result.rejected_rules and result.rejected_rules[0][0] == "broken"
    call = client.messages.calls[0]
    assert call["model"] == "claude-haiku-5-5"
    assert call["output_config"]["format"]["type"] == "json_schema"
    merged = la.proposed_ruleset(report(), result.accepted_rules)
    assert [r["id"] for r in merged["rules"]] == ["velocity_card_1h", "ai_card_velocity_1h"]
    md = la.render_markdown(report(), result, None)
    assert "ai_card_velocity_1h" in md and "Fino a 5 tentativi" in md


@pytest.mark.parametrize(
    ("text", "stop_reason"),
    [(None, "refusal"), ('{"summary": "cut', "max_tokens"), ("not json", "end_turn")],
)
async def test_refusal_truncation_and_bad_json_raise(text: str | None, stop_reason: str) -> None:
    with pytest.raises(la.AnalystError):
        await la.analyze_report(report(), client=fake_client(text, stop_reason))


def test_verdict_flags_false_positive_increase() -> None:
    before = {"detection_rate": 0.5, "false_positive_rate": 0.01}
    assert "da rivedere" in la.verdict(before, {"detection_rate": 0.8, "false_positive_rate": 0.03}, 3, 0)
    assert la.verdict(before, {"detection_rate": 0.7, "false_positive_rate": 0.01}, 3, 0).startswith("miglioramento")
    friction = la.verdict({**before, "legit_challenge_rate": 0.03}, {"detection_rate": 0.7, "false_positive_rate": 0.01, "legit_challenge_rate": 0.29}, 3, 0)
    assert "3DS" in friction and "da rivedere" in friction


def test_revised_rule_ids_do_not_stack_the_prefix() -> None:
    assert la.to_rule(la.RuleProposal.model_validate(proposal(id="ai_ai_velocity")), set())["id"] == "ai_velocity"


def verification(det: float, fp: float, friction: float) -> dict[str, Any]:
    before = {"detection_rate": 0.5, "false_positive_rate": 0.01, "legit_challenge_rate": 0.03, "fraud_approved_count": 10, "simulated_loss_minor": 1000}
    after = {"detection_rate": det, "false_positive_rate": fp, "legit_challenge_rate": friction, "fraud_approved_count": 5, "simulated_loss_minor": 500}
    return {"run_id": "r2", "before": before, "after": after, "closed": 3, "new": 0, "persistent": 1, "verdict": la.verdict(before, after, 3, 0)}


def test_tradeoff_prefers_the_round_that_spares_legitimate_customers() -> None:
    noisy = verification(0.64, 0.016, 0.157)
    clean = verification(0.637, 0.01, 0.03)
    assert la.tradeoff(clean) > la.tradeoff(noisy)
    assert la.tradeoff(None) == float("-inf")


async def test_feedback_payload_and_rounds_document(tmp_path) -> None:
    import sqlite3

    db = tmp_path / "redteam.sqlite"
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE transactions (run_id TEXT, action_kind TEXT, is_fraud BOOLEAN, decision TEXT, reason_code TEXT)")
        conn.executemany(
            "INSERT INTO transactions VALUES (?, 'pay', ?, ?, ?)",
            [("r2", 0, "challenge_3ds", "AI_GEO"), ("r2", 0, "approve", "OK"), ("r2", 1, "decline", "AI_VELOCITY_CARD")],
        )
    breakdown = la.reason_breakdown(db, "r2")
    assert breakdown == {"legit_blocked_or_challenged_by_reason": {"AI_GEO": 1}, "fraud_stopped_by_reason": {"AI_VELOCITY_CARD": 1}}
    first = await la.analyze_report(report(), client=fake_client(output(proposal())))
    ver = verification(0.64, 0.016, 0.157)
    payload = la.feedback_payload(report(), first, ver, breakdown)
    assert payload["your_previous_proposal"]["rules"][0]["id"] == "ai_card_velocity_1h"
    assert payload["verification"]["legit_blocked_or_challenged_by_reason"] == {"AI_GEO": 1}
    client = fake_client(output(proposal()))
    second = await la.analyze_report(report(), payload=payload, client=client)
    assert "your_previous_proposal" in json.loads(client.messages.calls[0]["messages"][0]["content"])
    md = la.render_rounds(report(), [(first, ver), (second, verification(0.637, 0.01, 0.03))], chosen=2)
    assert "## Giro 2 (scelto)" in md and "### Verifica automatica" in md
