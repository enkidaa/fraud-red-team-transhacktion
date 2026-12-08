"""Money view of a run: protection score, honest sales lost, fairness by customer profile."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from fraud_redteam.models import FinalStatus, TransactionRecord
from fraud_redteam.analysis.metrics import (
    CHALLENGE_ABANDONMENT,
    _metric_set,
    fairness_groups,
    protection_score,
)


T0 = datetime(2026, 1, 5, 8, tzinfo=UTC)


@pytest.fixture
def make_record():
    def make(*, seq: int, is_fraud: bool, final_status: str, amount_minor: int,
             scenario_label: str = "card_testing", three_ds_passed: bool | None = None) -> TransactionRecord:
        return TransactionRecord(
            run_id="run", seq=seq, agent_id=f"{scenario_label}-{seq:02d}", agent_type=scenario_label,
            sim_ts=T0 + timedelta(minutes=seq), wall_ts=T0, action_kind="pay", method="card",
            amount_minor=amount_minor, currency="EUR", identity_ref=f"id{seq}", device_ref=f"dev{seq}",
            ip="192.0.2.10", ip_country="IT", billing_country="IT", payment_id=f"pay_{seq}",
            three_ds_passed=three_ds_passed, final_status=FinalStatus(final_status), is_fraud=is_fraud,
            scenario_label=scenario_label,
        )
    return make


def test_protection_score_bounds_and_weights() -> None:
    assert protection_score(0, 0, 0, 0, 0) is None
    assert protection_score(10_000, 0, 50_000, 0, 0) == 100.0  # all fraud stopped, all sales kept
    assert protection_score(10_000, 10_000, 50_000, 50_000, 0) == 0.0  # everything wrong
    assert protection_score(10_000, 5_000, 50_000, 0, 0) == 75.0  # half the fraud euros got through
    # a challenged honest sale costs CHALLENGE_ABANDONMENT of its amount
    expected = round(100 * (0.5 + 0.5 * (1 - CHALLENGE_ABANDONMENT * 10_000 / 50_000)), 1)
    assert protection_score(10_000, 0, 50_000, 0, 10_000) == expected


def test_no_fraud_scores_on_sales_only() -> None:
    assert protection_score(0, 0, 10_000, 1_000, 0) == 95.0


def _rows(make_record):
    rows = [
        make_record(seq=1, is_fraud=True, final_status="approved", amount_minor=4_000),
        make_record(seq=2, is_fraud=True, final_status="declined", amount_minor=6_000),
        make_record(seq=3, is_fraud=False, final_status="approved", amount_minor=10_000, scenario_label="benign_regular"),
        make_record(seq=4, is_fraud=False, final_status="declined", amount_minor=2_000, scenario_label="benign_ai_shopper"),
        make_record(seq=5, is_fraud=False, final_status="declined", amount_minor=3_000, scenario_label="benign_ai_shopper"),
        make_record(seq=6, is_fraud=False, final_status="approved", amount_minor=5_000, scenario_label="benign_traveler", three_ds_passed=True),
    ]
    return rows


def test_metric_set_money_fields(make_record) -> None:
    m = _metric_set("overall", _rows(make_record))
    assert m.fraud_attempted_amount_minor == 10_000 and m.simulated_loss_minor == 4_000
    assert m.legit_amount_minor == 20_000
    assert m.legit_blocked_amount_minor == 5_000
    assert m.legit_challenged_amount_minor == 5_000
    assert m.protection_score == protection_score(10_000, 4_000, 20_000, 5_000, 5_000)


def test_live_rows_show_engine_decision_next_to_radar(make_record) -> None:
    from fraud_redteam.models import Decision
    from fraud_redteam.reporting.builder import live_settlement_rows

    card = make_record(seq=7, is_fraud=True, final_status="approved", amount_minor=1_000).model_copy(update={
        "decision": Decision.APPROVE, "settlement_live": True, "settlement_rail": "stripe", "settlement_ref": "pi_1",
        "settlement_status": "settled", "settlement_detail": {"outcome_type": "authorized", "risk_level": "normal"},
    })
    bank = make_record(seq=8, is_fraud=False, final_status="approved", amount_minor=2_000).model_copy(update={
        "decision": Decision.APPROVE, "settlement_live": True, "settlement_rail": "obp", "settlement_ref": "tr-1",
        "settlement_status": "settled", "settlement_detail": {"obp_status": "COMPLETED"},
    })
    rows = live_settlement_rows([card, bank])
    assert rows[0]["engine_decision"] == "approve" and rows[0]["radar_outcome"] == "authorized"
    assert rows[0]["radar_risk_level"] == "normal" and rows[1]["radar_outcome"] is None


def test_fairness_flags_profile_blocked_while_regulars_never_are(make_record) -> None:
    groups = {g.profile: g for g in fairness_groups(_rows(make_record))}
    assert set(groups) == {"benign_regular", "benign_ai_shopper", "benign_traveler"}
    ai = groups["benign_ai_shopper"]
    assert ai.flagged and ai.blocked == 2 and ai.blocked_amount_minor == 5_000 and "never blocked" in ai.note
    assert not groups["benign_regular"].flagged and not groups["benign_traveler"].flagged
