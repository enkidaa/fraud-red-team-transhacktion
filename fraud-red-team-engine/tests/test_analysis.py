"""Metrics, findings and rule inference on the hand-built fixture (tests/fixtures/transactions.jsonl).

Expected values are computed by hand from the fixture:
- card-testing: 12 fraud payment rows (2 more are error / dry run), 3 engine blocks,
  5 approved (780 cents), 3 issuer declines + 1 rail decline.
- high-value-fraud: 20 fraud payment rows, 8 engine blocks, 11 approved (247900 cents).
- legit-traffic: 20 legit payment rows (+1 warm-up, +1 create_account), 3 engine blocks,
  4 with a 3DS challenge, 1 issuer decline and 1 rail decline (not false positives).
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from fraud_redteam.analysis import (
    agents_from_records,
    compute_metrics,
    generate_findings,
    infer_rules,
    load_countermeasures,
    load_records,
    undetected_fraud_agents,
)
from fraud_redteam.analysis.findings import severity_for
from fraud_redteam.models import AgentInfo, Decision, FinalStatus, TransactionRecord

FIXTURE = Path(__file__).parent / "fixtures" / "transactions.jsonl"
PERSONAS = {
    "lg_reg1": "regular_customer",
    "lg_reg2": "regular_customer",
    "lg_trav1": "traveler",
    "lg_new1": "new_customer",
    "lg_big1": "big_spender",
}
RULESET = {
    "version": 1,
    "thresholds": {"challenge_3ds": 30, "review": 60, "decline": 80},
    "rules": [
        {"id": "velocity_card_1h", "type": "velocity", "entity": "card", "window": "1h", "max_count": 3, "score": 50, "reason_code": "VELOCITY_CARD"},
        {"id": "velocity_card_1h_block", "type": "velocity", "entity": "card", "window": "1h", "max_count": 5, "score": 80, "reason_code": "VELOCITY_CARD_BLOCK"},
        {"id": "amount_absolute", "type": "amount_threshold", "max_amount_eur": 250, "score": 35, "reason_code": "HIGH_AMOUNT"},
        {"id": "amount_new_account", "type": "amount_threshold", "max_amount_eur": 100, "when": {"account_age_lt": "7d"}, "score": 40, "reason_code": "HIGH_AMOUNT_NEW_ACCOUNT"},
        {"id": "amount_block", "type": "amount_threshold", "max_amount_eur": 1000, "score": 80, "reason_code": "HIGH_AMOUNT_BLOCK"},
    ],
}


@pytest.fixture(scope="module")
def records() -> list[TransactionRecord]:
    return load_records(FIXTURE)


@pytest.fixture(scope="module")
def agents(records: list[TransactionRecord]) -> list[AgentInfo]:
    return agents_from_records(records, PERSONAS)


def _by_scope(per: list) -> dict:
    return {m.scope: m for m in per}


# ---------------------------------------------------------------------------
# Fixture shape
# ---------------------------------------------------------------------------


def test_fixture_covers_required_cases(records: list[TransactionRecord]) -> None:
    assert 55 <= len(records) <= 65
    statuses = {r.final_status for r in records}
    assert {
        FinalStatus.APPROVED,
        FinalStatus.DECLINED,
        FinalStatus.HELD_FOR_REVIEW,
        FinalStatus.CHALLENGE_FAILED,
        FinalStatus.ISSUER_DECLINED,
        FinalStatus.RAIL_DECLINED,
        FinalStatus.ERROR,
        FinalStatus.DRY_RUN,
        FinalStatus.COMPLETED,
    } <= statuses
    assert any(r.three_ds_passed is True for r in records) and any(r.three_ds_passed is False for r in records)
    live_rails = {r.settlement_rail for r in records if r.settlement_live}
    assert live_rails == {"stripe", "obp"}
    assert {r.scenario_label for r in records if r.is_fraud} == {"card-testing", "high-value-fraud"}
    # No full card number anywhere in the fixture.
    text = FIXTURE.read_text(encoding="utf-8")
    assert re.search(r"\d{12,19}", text) is None


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------


def test_overall_metrics(records: list[TransactionRecord], agents: list[AgentInfo]) -> None:
    overall, _ = compute_metrics(records, agents)
    assert overall.scope == "overall"
    assert (overall.n_payments, overall.n_fraud, overall.n_legit) == (52, 32, 20)
    assert overall.detection_rate == pytest.approx(11 / 32)
    assert overall.end_to_end_block_rate == pytest.approx(16 / 32)
    assert overall.false_positive_rate == pytest.approx(3 / 20)
    assert overall.legit_challenge_rate == pytest.approx(4 / 20)
    assert overall.precision == pytest.approx(11 / 14)
    assert overall.fraud_approved_count == 16
    assert overall.simulated_loss_minor == 780 + 247900
    assert overall.time_to_detect_attempts == pytest.approx((6 + 5 + 5) / 3)
    assert overall.time_to_detect_sim_seconds == pytest.approx((300 + 1200 + 28800) / 3)
    assert overall.live_settlements == 8


def test_per_scenario_metrics(records: list[TransactionRecord], agents: list[AgentInfo]) -> None:
    _, per = compute_metrics(records, agents)
    scopes = _by_scope(per)
    assert set(scopes) == {"card-testing", "high-value-fraud", "legit-traffic"}
    ct = scopes["card-testing"]
    assert (ct.n_fraud, ct.detection_rate, ct.fraud_approved_count, ct.simulated_loss_minor) == (12, 0.25, 5, 780)
    assert ct.end_to_end_block_rate == pytest.approx(7 / 12)
    assert (ct.time_to_detect_attempts, ct.time_to_detect_sim_seconds) == (6, 300)
    hv = scopes["high-value-fraud"]
    assert (hv.n_fraud, hv.detection_rate, hv.simulated_loss_minor) == (20, 0.4, 247900)
    assert (hv.time_to_detect_attempts, hv.time_to_detect_sim_seconds) == (5, 15000)
    lg = scopes["legit-traffic"]
    assert lg.detection_rate is None and lg.precision == 0.0
    assert lg.false_positive_rate == pytest.approx(0.15)


def test_issuer_and_rail_declines_are_neither_detections_nor_false_positives(
    records: list[TransactionRecord], agents: list[AgentInfo]
) -> None:
    overall, _ = compute_metrics(records, agents)
    flipped = [
        r.model_copy(update={"final_status": FinalStatus.DECLINED})
        if r.final_status in (FinalStatus.ISSUER_DECLINED, FinalStatus.RAIL_DECLINED)
        else r
        for r in records
    ]
    flipped_overall, _ = compute_metrics(flipped, agents)
    # Same rows counted, but issuer/rail declines only matter once they become engine blocks.
    assert flipped_overall.n_payments == overall.n_payments
    assert flipped_overall.detection_rate > overall.detection_rate
    assert flipped_overall.false_positive_rate > overall.false_positive_rate
    # They do count for the end-to-end block rate (fraud not approved by anyone).
    assert overall.end_to_end_block_rate > overall.detection_rate


def test_error_dry_run_warmup_and_non_payment_rows_are_excluded(
    records: list[TransactionRecord], agents: list[AgentInfo]
) -> None:
    overall, _ = compute_metrics(records, agents)
    noisy = list(records)
    base = records[0]
    for i, status in enumerate([FinalStatus.ERROR, FinalStatus.DRY_RUN, FinalStatus.COMPLETED, FinalStatus.FAILED]):
        noisy.append(
            base.model_copy(update={"seq": 1000 + i, "final_status": status, "is_fraud": True, "amount_minor": 99999})
        )
    noisy.append(base.model_copy(update={"seq": 2000, "is_warmup": True, "is_fraud": True, "final_status": FinalStatus.APPROVED}))
    noisy.append(base.model_copy(update={"seq": 2001, "action_kind": "create_account", "final_status": FinalStatus.DECLINED}))
    again, _ = compute_metrics(noisy, agents)
    assert again.model_dump() == overall.model_dump()


def test_undetected_agents_reported_separately(records: list[TransactionRecord], agents: list[AgentInfo]) -> None:
    assert undetected_fraud_agents(records, agents) == ["bt1", "ct2"]


def test_empty_records() -> None:
    overall, per = compute_metrics([], [])
    assert overall.n_payments == 0 and overall.detection_rate is None and per == []


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


def test_findings_keys_severity_and_order(records: list[TransactionRecord], agents: list[AgentInfo]) -> None:
    findings = generate_findings(records, agents, RULESET)
    keys = [f.finding_key for f in findings]
    assert keys[:2] == ["high-value-fraud:amount_envelope", "high-value-fraud:bank_transfer"]
    assert {
        "card-testing:amount_envelope",
        "card-testing:cards_per_device",
        "card-testing:device_velocity",
        "card-testing:issuer_reliance",
        "high-value-fraud:card_velocity",
        "high-value-fraud:geo_mismatch",
        "high-value-fraud:challenge_passed",
        "high-value-fraud:issuer_reliance",
    } <= set(keys)
    assert len(keys) == len(set(keys))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    ranks = [(order[f.severity], -f.impact_minor) for f in findings]
    assert ranks == sorted(ranks)
    for f in findings:
        assert f.countermeasure.strip()
        assert f.radar_rule and f.obp_control
        assert "{" not in f.countermeasure and "{" not in (f.radar_rule or "")
        assert f.evidence


def test_amount_envelope_conditions(records: list[TransactionRecord], agents: list[AgentInfo]) -> None:
    f = next(f for f in generate_findings(records, agents, RULESET) if f.finding_key == "high-value-fraud:amount_envelope")
    assert f.severity == "critical" and f.impact_minor == 247900
    conds = {(c.dimension, c.entity, c.window): c.value for c in f.conditions}
    assert conds[("amount_eur", "card", None)] == 300.0
    assert conds[("amount_eur", "bank_transfer", None)] == 800.0
    assert conds[("attempts_per_card", "card", "1h")] == 4
    assert conds[("card_country/ip_country/shipping_country", None, None)] == ["carta US / IP BR / spedizione GB"]
    assert conds[("method", None, None)] == ["bank_transfer", "card"]
    # Evidence ids are payment ids, the largest approved amount first.
    by_id = {r.payment_id: r for r in records}
    assert by_id[f.evidence[0]].amount_minor == 80000


def test_bank_transfer_and_velocity_findings(records: list[TransactionRecord], agents: list[AgentInfo]) -> None:
    findings = {f.finding_key: f for f in generate_findings(records, agents, RULESET)}
    bank = findings["high-value-fraud:bank_transfer"]
    assert bank.impact_minor == 120000
    assert "max_single_amount" in (bank.obp_control or "")
    assert "max_monthly_amount" in (bank.obp_control or "")
    vel = findings["high-value-fraud:card_velocity"]
    assert vel.conditions[0].value == 4 and vel.conditions[0].window == "1h"
    assert vel.impact_minor == 3 * 8000  # the 2nd, 3rd and 4th attempt on the card
    assert ":total_charges_per_card_number_hourly: > 3" in (vel.radar_rule or "")
    cpd = findings["card-testing:cards_per_device"]
    assert cpd.conditions[0].value == 4
    assert ":card_count_for_ip_address_daily:" in (cpd.radar_rule or "")
    assert findings["high-value-fraud:issuer_reliance"].severity == "medium"  # capped


def test_not_detected_finding_for_scenario_with_zero_detection() -> None:
    t0 = datetime(2026, 1, 5, 8, tzinfo=timezone.utc)

    def row(seq: int, final: FinalStatus, amount: int) -> TransactionRecord:
        return TransactionRecord(
            run_id="r", seq=seq, agent_id="slow1", agent_type="low_and_slow", sim_ts=t0 + timedelta(days=seq),
            wall_ts=t0, action_kind="pay", method="card", amount_minor=amount, card_fingerprint=f"fp{seq}",
            card_country="IT", device_ref=f"d{seq}", ip=f"192.0.2.{seq}", ip_country="IT", shipping_country="IT",
            payment_id=f"p{seq}", decision=Decision.APPROVE, final_status=final, is_fraud=True,
            scenario_label="low-and-slow",
        )

    recs = [row(1, FinalStatus.APPROVED, 2500), row(2, FinalStatus.APPROVED, 2900), row(3, FinalStatus.ISSUER_DECLINED, 2000)]
    findings = generate_findings(recs, agents_from_records(recs), {})
    keys = {f.finding_key: f for f in findings}
    nd = keys["low-and-slow:not_detected"]
    assert nd.severity == "critical" and nd.impact_minor == 5400 and nd.countermeasure
    assert findings[0].finding_key == "low-and-slow:not_detected"
    # Detection rate 0 but nothing approved: still reported, as high.
    only_issuer = [row(3, FinalStatus.ISSUER_DECLINED, 2000)]
    nd2 = next(f for f in generate_findings(only_issuer, [], {}) if f.finding_key.endswith("not_detected"))
    assert nd2.severity == "high"


def test_every_finding_has_countermeasure_even_without_catalog(records: list[TransactionRecord], agents: list[AgentInfo]) -> None:
    findings = generate_findings(records, agents, RULESET, catalog={})
    assert findings and all(f.countermeasure.strip() for f in findings)


def test_catalog_covers_all_gap_types(records: list[TransactionRecord], agents: list[AgentInfo]) -> None:
    catalog = load_countermeasures()
    gaps = {f.finding_key.split(":", 1)[1] for f in generate_findings(records, agents, RULESET)}
    assert gaps | {"not_detected"} <= set(catalog)
    for entry in catalog.values():
        assert entry["countermeasure"].strip() and entry["radar_rule"] and entry["obp_control"]


def test_severity_formula() -> None:
    assert severity_for(150_000, 0.4) == "critical"
    assert severity_for(1_000, 0.0) == "high"
    assert severity_for(30_000, 0.9) == "medium"
    assert severity_for(100, 0.95) == "low"


# ---------------------------------------------------------------------------
# Rule inference
# ---------------------------------------------------------------------------


def _inferred(records: list[TransactionRecord]) -> dict:
    return {(r.conditions[0].dimension, r.decision): r for r in infer_rules(records, RULESET)}


def test_infer_amount_threshold_for_3ds(records: list[TransactionRecord]) -> None:
    r = _inferred(records)[("amount_eur", Decision.CHALLENGE_3DS)]
    assert r.conditions[0].operator == ">" and r.conditions[0].value == pytest.approx(250.0)
    assert r.matched_rule_id == "amount_absolute" and r.true_value == 250 and r.abs_error == pytest.approx(0.0)
    assert 0.5 < r.confidence <= 1 and r.samples > 10


def test_infer_amount_threshold_for_decline(records: list[TransactionRecord]) -> None:
    r = _inferred(records)[("amount_eur", Decision.DECLINE)]
    assert r.conditions[0].value == pytest.approx(1000.0)
    assert (r.matched_rule_id, r.true_value, r.abs_error) == ("amount_block", 1000, 0.0)


def test_infer_card_velocity(records: list[TransactionRecord]) -> None:
    inferred = _inferred(records)
    decline = inferred[("attempts_per_card", Decision.DECLINE)]
    assert decline.conditions[0].value == 5 and decline.conditions[0].window == "1h"
    assert (decline.matched_rule_id, decline.true_value, decline.abs_error) == ("velocity_card_1h_block", 5, 0.0)
    challenge = inferred[("attempts_per_card", Decision.CHALLENGE_3DS)]
    assert (challenge.conditions[0].value, challenge.matched_rule_id, challenge.true_value) == (3, "velocity_card_1h", 3)


def test_inference_reports_error_against_a_different_ruleset(records: list[TransactionRecord]) -> None:
    shifted = {"rules": [{"id": "amt", "type": "amount_threshold", "max_amount_eur": 200, "score": 35, "reason_code": "HIGH_AMOUNT"}]}
    r = next(r for r in infer_rules(records, shifted) if r.decision == Decision.CHALLENGE_3DS and r.conditions[0].dimension == "amount_eur")
    assert r.matched_rule_id == "amt" and r.abs_error == pytest.approx(50.0)


def test_inference_without_ruleset_or_data() -> None:
    assert infer_rules([], {}) == []
    recs = load_records(FIXTURE)
    rules = infer_rules(recs, {})
    assert rules and all(r.matched_rule_id is None and r.abs_error is None for r in rules)
