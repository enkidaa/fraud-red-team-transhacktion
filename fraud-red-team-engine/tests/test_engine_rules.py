"""Fraud engine rule semantics, exercised through the checkout service (no HTTP)."""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from fraud_redteam.mock_checkout.fraud_engine.rules import load_ruleset, ruleset_hash, validate_ruleset
from fraud_redteam.mock_checkout.service import MockCheckout
from fraud_redteam.models import (
    AccountCreateRequest,
    Address,
    BankPayload,
    CardPayload,
    Decision,
    PaymentRequest,
    PaymentStatus,
)
from fraud_redteam.simulation.cards import issuer_live, make_card, make_pan

T0 = datetime(2026, 1, 5, 8, 0, tzinfo=UTC)
KEY = b"test-key"


def pan_for(*, live: bool = True, bin6: str = "990001", seed: int = 1) -> str:
    return make_card("c", random.Random(seed), KEY, bin6=bin6, live=live).pan.get_secret_value()


def addr(country: str) -> Address:
    return Address(line1="Via Roma 1", city="Milano", postal_code="20100", country=country)


_seq = 0


def pay(
    ts: datetime,
    *,
    pan: str | None = None,
    amount_minor: int = 1000,
    device: str = "dev-1",
    ip: str = "192.0.2.10",
    ip_country: str = "IT",
    shipping: str = "IT",
    account_id: str | None = None,
    bank: BankPayload | None = None,
) -> PaymentRequest:
    global _seq
    _seq += 1
    card = None
    if bank is None:
        card = CardPayload(pan=pan or pan_for(), exp_month=12, exp_year=2030)
    return PaymentRequest(
        idempotency_key=f"run-{_seq}",
        amount_minor=amount_minor,
        method="bank_transfer" if bank else "card",
        card=card,
        bank=bank,
        account_id=account_id,
        email="mario.rossi@example.com",
        device_id=device,
        ip=ip,
        ip_country=ip_country,
        billing_address=addr("IT"),
        shipping_address=addr(shipping),
        timestamp=ts,
    )


def checkout(*rules: dict[str, Any], thresholds: dict[str, float] | None = None, mode: str = "detailed") -> MockCheckout:
    ruleset = {
        "version": 1,
        "thresholds": thresholds or {"challenge_3ds": 30, "review": 60, "decline": 80},
        "response": {"reason_codes": mode},
        "rules": list(rules),
    }
    return MockCheckout(ruleset=ruleset)


VELOCITY_CARD_3 = {"id": "v", "type": "velocity", "entity": "card", "window": "1h", "max_count": 3, "score": 100, "reason_code": "VELOCITY_CARD"}


async def test_velocity_off_by_one_current_attempt_counts() -> None:
    co = checkout(VELOCITY_CARD_3)
    pan = pan_for()
    for minutes in (0, 1, 2):  # 1st..3rd attempt: count 3, not > 3
        resp = await co.submit_payment(pay(T0 + timedelta(minutes=minutes), pan=pan))
        assert resp.status == PaymentStatus.APPROVED
    resp = await co.submit_payment(pay(T0 + timedelta(minutes=59), pan=pan))  # 4th inside (t-1h, t]
    assert resp.decision == Decision.DECLINE and resp.reason_code == "VELOCITY_CARD"
    # declined attempts count too: 5th still sees 4 previous attempts in the window
    resp = await co.submit_payment(pay(T0 + timedelta(minutes=59, seconds=30), pan=pan))
    assert resp.decision == Decision.DECLINE


async def test_velocity_window_is_open_on_the_left() -> None:
    co = checkout(VELOCITY_CARD_3)
    pan = pan_for()
    for minutes in (0, 1, 2):
        await co.submit_payment(pay(T0 + timedelta(minutes=minutes), pan=pan))
    # at exactly t0 + 1h the attempt at t0 is outside (t-1h, t]: 2 previous + current = 3
    resp = await co.submit_payment(pay(T0 + timedelta(hours=1), pan=pan))
    assert resp.status == PaymentStatus.APPROVED and resp.reason_code == "OK"


async def test_velocity_uses_event_time_not_wall_clock() -> None:
    co = checkout(VELOCITY_CARD_3)
    pan = pan_for()
    for day in range(6):  # six attempts sent in a few ms, one simulated day apart
        resp = await co.submit_payment(pay(T0 + timedelta(days=day), pan=pan))
        assert resp.status == PaymentStatus.APPROVED


NEW_ACCOUNT = {
    "id": "a", "type": "amount_threshold", "max_amount_eur": 100, "when": {"account_age_lt": "7d"},
    "score": 100, "reason_code": "HIGH_AMOUNT_NEW_ACCOUNT",
}


def account(co: MockCheckout, age: timedelta) -> str:
    req = AccountCreateRequest(
        email="anna@example.com", name="Anna", country="IT", device_id="dev-1", ip="192.0.2.10",
        ip_country="IT", timestamp=T0 - age,
    )
    return co.create_account(req).account_id


@pytest.mark.parametrize(
    ("age", "amount_minor", "expected"),
    [
        (timedelta(days=8), 15000, Decision.APPROVE),  # old account
        (timedelta(days=6), 15000, Decision.DECLINE),  # young account
        (timedelta(days=7), 15000, Decision.APPROVE),  # age == 7d is not < 7d
        (timedelta(days=1), 9000, Decision.APPROVE),  # under the amount
        (None, 15000, Decision.DECLINE),  # guest checkout = age 0
    ],
)
async def test_account_age(age: timedelta | None, amount_minor: int, expected: Decision) -> None:
    co = checkout(NEW_ACCOUNT)
    account_id = account(co, age) if age is not None else None
    resp = await co.submit_payment(pay(T0, amount_minor=amount_minor, account_id=account_id))
    assert resp.decision == expected


async def test_geo_pairs_score_each_mismatch() -> None:
    all_pairs = {"id": "g", "type": "geo_mismatch", "pairs": [["card", "ip"], ["card", "shipping"], ["ip", "shipping"]],
                 "score_per_mismatch": 20, "reason_code": "GEO"}
    card_ip = {**all_pairs, "pairs": [["card", "ip"]]}
    pan_it = pan_for(bin6="990001")  # BIN country IT

    co = checkout(all_pairs)
    r = await co.submit_payment(pay(T0, pan=pan_it, ip_country="FR", shipping="DE"))
    assert co.white_box(r.payment_id)["score"] == 60 and r.decision == Decision.REVIEW

    co = checkout(card_ip)
    r = await co.submit_payment(pay(T0, pan=pan_it, ip_country="FR", shipping="DE"))
    assert co.white_box(r.payment_id)["score"] == 20 and r.decision == Decision.APPROVE and r.reason_code == "GEO"

    co = checkout(all_pairs)
    r = await co.submit_payment(pay(T0, pan=pan_it, ip_country="IT", shipping="IT"))
    assert co.white_box(r.payment_id)["score"] == 0 and r.reason_code == "OK"


DECLINE_RATE = {"id": "d", "type": "decline_rate", "entity": "device", "window": "1h", "min_attempts": 4,
                "max_rate": 0.5, "score": 100, "reason_code": "DECLINE_RATE_DEVICE"}


async def test_decline_rate_counts_issuer_declines() -> None:
    co = checkout(DECLINE_RATE)
    pans = [pan_for(live=False, seed=s) for s in (1, 2, 3)] + [pan_for(live=True, seed=4)]
    for i, pan in enumerate(pans):
        r = await co.submit_payment(pay(T0 + timedelta(minutes=i), pan=pan))
        assert r.status == (PaymentStatus.APPROVED if issuer_live(pan) else PaymentStatus.ISSUER_DECLINED)
    r = await co.submit_payment(pay(T0 + timedelta(minutes=5), pan=pan_for(seed=5)))  # 3/4 = 0.75 > 0.5
    assert r.decision == Decision.DECLINE and r.reason_code == "DECLINE_RATE_DEVICE"


async def test_decline_rate_needs_rate_strictly_above_and_min_attempts() -> None:
    co = checkout(DECLINE_RATE)
    pans = [pan_for(live=False, seed=1), pan_for(live=False, seed=2), pan_for(seed=3)]
    for i, pan in enumerate(pans):
        await co.submit_payment(pay(T0 + timedelta(minutes=i), pan=pan))
    r = await co.submit_payment(pay(T0 + timedelta(minutes=3), pan=pan_for(seed=4)))  # only 3 previous attempts
    assert r.decision == Decision.APPROVE
    r = await co.submit_payment(pay(T0 + timedelta(minutes=4), pan=pan_for(seed=5)))  # 2/4 = 0.5, not > 0.5
    assert r.decision == Decision.APPROVE


async def test_bin_blocklist() -> None:
    co = checkout({"id": "b", "type": "bin_blocklist", "bins": ["990666"], "score": 100, "reason_code": "BIN_BLOCKED"})
    r = await co.submit_payment(pay(T0, pan=pan_for(bin6="990666")))
    assert r.decision == Decision.DECLINE and r.status == PaymentStatus.DECLINED and r.reason_code == "BIN_BLOCKED"
    r = await co.submit_payment(pay(T0, pan=pan_for(bin6="990001")))
    assert r.decision == Decision.APPROVE


async def test_sequential_cards() -> None:
    co = checkout({"id": "s", "type": "sequential_cards", "entity": "device", "window": "1h", "min_run": 3,
                   "score": 100, "reason_code": "SEQUENTIAL_CARDS"})
    pans = [make_pan("990001", 500_000 + i) for i in (0, 2, 1)]  # third card fills the gap: run of 3
    decisions = [(await co.submit_payment(pay(T0 + timedelta(minutes=i), pan=p))).decision for i, p in enumerate(pans)]
    assert decisions == [Decision.APPROVE, Decision.APPROVE, Decision.DECLINE]
    # same run on another device: not linked
    r = await co.submit_payment(pay(T0, pan=make_pan("990001", 500_003), device="dev-2"))
    assert r.decision == Decision.APPROVE


async def test_distinct_cards_per_device() -> None:
    co = checkout({"id": "c", "type": "distinct_count", "entity": "device", "distinct": "card", "window": "24h",
                   "max_distinct": 3, "score": 45, "reason_code": "MANY_CARDS_DEVICE"})
    pans = [pan_for(seed=s) for s in range(4)]
    out = [await co.submit_payment(pay(T0 + timedelta(minutes=i), pan=p)) for i, p in enumerate(pans)]
    assert [r.decision for r in out[:3]] == [Decision.APPROVE] * 3
    assert out[3].decision == Decision.CHALLENGE_3DS and out[3].status == PaymentStatus.CHALLENGE_REQUIRED
    # reusing a known card does not add a distinct value
    r = await co.submit_payment(pay(T0 + timedelta(minutes=5), pan=pans[0]))
    assert r.decision == Decision.CHALLENGE_3DS  # still 4 distinct in the window


async def test_reason_code_tie_breaks_by_file_order_and_generic_mode() -> None:
    a = {"id": "a1", "type": "amount_threshold", "max_amount_eur": 10, "score": 40, "reason_code": "FIRST"}
    b = {"id": "a2", "type": "amount_threshold", "max_amount_eur": 10, "score": 40, "reason_code": "SECOND"}
    co = checkout(a, b)
    r = await co.submit_payment(pay(T0, amount_minor=5000))
    assert r.reason_code == "FIRST" and r.decision == Decision.DECLINE  # 80 >= decline
    co = checkout(a, b, mode="generic")
    r = await co.submit_payment(pay(T0, amount_minor=5000))
    assert r.reason_code == "DECLINED"
    r = await co.submit_payment(pay(T0, amount_minor=500))
    assert r.reason_code == "OK"


async def test_score_is_capped_and_bank_account_velocity() -> None:
    rule = {"id": "vb", "type": "velocity", "entity": "bank_account", "window": "1h", "max_count": 1,
            "score": 90, "reason_code": "VELOCITY_BANK"}
    co = checkout(rule, {**rule, "id": "vb2"})
    bank = BankPayload(account_number="SIM0000000001", country="IT")
    r1 = await co.submit_payment(pay(T0, bank=bank))
    assert r1.status == PaymentStatus.APPROVED and r1.settlement is not None
    r2 = await co.submit_payment(pay(T0 + timedelta(minutes=1), bank=bank))
    assert r2.decision == Decision.DECLINE and co.white_box(r2.payment_id)["score"] == 100


def test_baseline_and_hardened_rulesets_load() -> None:
    base = load_ruleset("config/fraud_rules.yaml")
    hard = load_ruleset("config/fraud_rules_hardened.yaml")
    assert len(ruleset_hash(base)) == 16 and ruleset_hash(base) != ruleset_hash(hard)
    assert ruleset_hash(base) == ruleset_hash(dict(reversed(list(base.items()))))  # canonical JSON
    ids = {r["id"] for r in base["rules"]}
    assert {"velocity_card_1h", "velocity_device_1h", "velocity_ip_1h", "velocity_account_24h", "bin_blocklist",
            "cards_per_device_24h", "cards_per_account_24h", "decline_rate_device_1h"} <= ids
    assert any(r["type"] == "velocity" and r["entity"] == "card" and r["score"] >= 80 for r in base["rules"])
    assert ids <= {r["id"] for r in hard["rules"]}


def test_invalid_ruleset_rejected() -> None:
    with pytest.raises(ValidationError):
        validate_ruleset({"rules": [{"id": "x", "type": "velocity", "entity": "planet", "window": "1h",
                                     "max_count": 1, "score": 1, "reason_code": "X"}]})
    with pytest.raises(ValidationError):
        validate_ruleset({"rules": [VELOCITY_CARD_3, VELOCITY_CARD_3]})  # duplicate ids
