"""Mock checkout over HTTP (in process): 422 without echo, full flow via MockCheckoutAdapter."""

from __future__ import annotations

import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from fraud_redteam.mock_checkout.app import create_app
from fraud_redteam.mock_checkout.fraud_engine.rules import load_ruleset, ruleset_hash
from fraud_redteam.models import (
    AccountCreateRequest,
    Address,
    CardPayload,
    Decision,
    PaymentRequest,
    PaymentStatus,
    SettlementRequest,
    SettlementResult,
    ThreeDSResult,
)
from fraud_redteam.safety import AuditLog, RunControl, build_client, load_safety_config
from fraud_redteam.safety.guard import GuardedTarget
from fraud_redteam.settlement.base import SettlementRail, SettlementRouter
from fraud_redteam.simulation.cards import make_card
from fraud_redteam.targets.dryrun import DryRunAdapter
from fraud_redteam.targets.mock import MockCheckoutAdapter, TargetHTTPError

T0 = datetime(2026, 1, 5, 8, 0, tzinfo=UTC)
NON_TEST_PAN = "4111111111111111"  # Luhn-valid, not on a project BIN


def live_pan(seed: int = 7, bin6: str = "990001") -> str:
    return make_card("c", random.Random(seed), b"k", bin6=bin6, live=True).pan.get_secret_value()


def addr(country: str = "IT") -> Address:
    return Address(line1="Via Roma 1", city="Milano", postal_code="20100", country=country)


def payment(pan: str, ts: datetime, *, key: str, amount_minor: int = 2500, account_id: str | None = None) -> PaymentRequest:
    return PaymentRequest(
        idempotency_key=key, amount_minor=amount_minor, method="card",
        card=CardPayload(pan=pan, exp_month=12, exp_year=2030), account_id=account_id,
        email="luca.bianchi@example.com", device_id="dev-abc", ip="198.51.100.7", ip_country="IT",
        billing_address=addr(), shipping_address=addr(), timestamp=ts,
    )


def adapter_for(app: object) -> MockCheckoutAdapter:
    cfg = load_safety_config()
    client = build_client(cfg, "target", base_url="http://mock.local:80", inner=httpx.ASGITransport(app=app))
    return MockCheckoutAdapter(client)


async def raw_client(app: object) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://mock.local")


@pytest.mark.parametrize("pan", [NON_TEST_PAN, live_pan()])
async def test_422_never_echoes_the_pan(pan: str) -> None:
    app = create_app()
    body = payment(pan, T0, key="k1").wire_json()
    body["amount_minor"] = "not-a-number"  # schema error next to a real-looking PAN
    body[pan] = pan  # extra field whose name and value are the PAN
    async with await raw_client(app) as client:
        resp = await client.post("/payments", json=body)
    assert resp.status_code == 422
    assert pan not in resp.text and pan[6:] not in resp.text


async def test_non_test_card_rejected_without_echo() -> None:
    app = create_app()
    body = payment(live_pan(), T0, key="k1").wire_json()
    body["card"]["pan"] = NON_TEST_PAN
    async with await raw_client(app) as client:
        resp = await client.post("/payments", json=body)
    assert resp.status_code == 422 and resp.json()["error"] == "non_test_data"
    assert NON_TEST_PAN not in resp.text


async def test_full_flow_through_adapter() -> None:
    app = create_app()
    adapter = adapter_for(app)
    ruleset = load_ruleset("config/fraud_rules.yaml")
    assert await adapter.reset("run-1", ruleset) == ruleset_hash(ruleset)

    acct = await adapter.create_account(AccountCreateRequest(
        email="luca.bianchi@example.com", name="Luca Bianchi", country="IT", device_id="dev-abc",
        ip="198.51.100.7", ip_country="IT", timestamp=T0 - timedelta(days=2),  # bootstrap, in the past
    ))
    assert acct.account_id == "acct_000001" and acct.created_at == T0 - timedelta(days=2)

    pan = live_pan()
    ok = await adapter.submit_payment(payment(pan, T0, key="run-1-1", account_id=acct.account_id))
    assert ok.payment_id == "pay_000001" and ok.status == PaymentStatus.APPROVED and ok.decision == Decision.APPROVE
    assert ok.reason_code == "OK" and ok.settlement is not None and ok.settlement.rail == "simulated"

    # idempotent replay returns the same payment
    again = await adapter.submit_payment(payment(pan, T0, key="run-1-1", account_id=acct.account_id))
    assert again.payment_id == ok.payment_id

    # 150 EUR on a 2-day-old account -> HIGH_AMOUNT_NEW_ACCOUNT (40) -> 3DS challenge
    ch = await adapter.submit_payment(payment(pan, T0 + timedelta(minutes=5), key="run-1-2", amount_minor=15000,
                                              account_id=acct.account_id))
    assert ch.status == PaymentStatus.CHALLENGE_REQUIRED and ch.reason_code == "HIGH_AMOUNT_NEW_ACCOUNT"
    assert ch.challenge_id is not None
    done = await adapter.complete_3ds(ch.payment_id, ThreeDSResult(challenge_id=ch.challenge_id, passed=True,
                                                                   timestamp=T0 + timedelta(minutes=6)))
    assert done.status == PaymentStatus.APPROVED and done.decision == Decision.CHALLENGE_3DS
    with pytest.raises(TargetHTTPError) as err:  # already completed
        await adapter.complete_3ds(ch.payment_id, ThreeDSResult(challenge_id=ch.challenge_id, passed=True,
                                                                timestamp=T0 + timedelta(minutes=7)))
    assert err.value.status_code == 409

    ch2 = await adapter.submit_payment(payment(pan, T0 + timedelta(minutes=10), key="run-1-3", amount_minor=15000,
                                               account_id=acct.account_id))
    failed = await adapter.complete_3ds(ch2.payment_id, ThreeDSResult(challenge_id=ch2.challenge_id or "", passed=False,
                                                                      timestamp=T0 + timedelta(minutes=11)))
    assert failed.status == PaymentStatus.CHALLENGE_FAILED

    blocked = await adapter.submit_payment(payment(live_pan(bin6="990666"), T0 + timedelta(minutes=12), key="run-1-4"))
    assert blocked.status == PaymentStatus.DECLINED and blocked.reason_code == "BIN_BLOCKED"

    # reset clears the state: ids restart, history is gone
    assert await adapter.reset("run-2", ruleset) == ruleset_hash(ruleset)
    fresh = await adapter.submit_payment(payment(pan, T0, key="run-2-1"))
    assert fresh.payment_id == "pay_000001"
    await adapter.aclose()


async def test_card_velocity_through_guarded_target_and_audit_has_no_pan(tmp_path: Path) -> None:
    cfg = load_safety_config()
    app = create_app()
    audit_path = tmp_path / "audit.jsonl"
    guarded = GuardedTarget(
        adapter_for(app), RunControl(tmp_path, max_transactions=50, max_wall_clock_s=60, max_llm_calls=0),
        AuditLog(audit_path, "run-g", "test"), cfg,
    )
    await guarded.reset("run-g", load_ruleset("config/fraud_rules.yaml"))
    pan = live_pan(seed=11)
    statuses = []
    for i in range(9):  # baseline: >5/h -> VELOCITY_CARD (challenge), >8/h -> VELOCITY_CARD_HARD (decline)
        r = await guarded.submit_payment(payment(pan, T0 + timedelta(minutes=i), key=f"g-{i}"), agent_id="a1")
        statuses.append(r.status)
    assert statuses[:5] == [PaymentStatus.APPROVED] * 5
    assert statuses[5] == PaymentStatus.CHALLENGE_REQUIRED
    assert statuses[8] == PaymentStatus.DECLINED
    text = audit_path.read_text(encoding="utf-8")
    assert pan not in text and len(text.splitlines()) == 10
    await guarded.aclose()


class _RadarBlocks(SettlementRail):
    name = "stripe"

    async def settle(self, req: SettlementRequest) -> SettlementResult:
        assert req.card is not None and "pan" not in json.dumps(req.model_dump(mode="json"))
        return SettlementResult(rail="stripe", status="rail_declined", live=True, detail={"radar": "block"})


async def test_settlement_router_result_is_mapped() -> None:
    app = create_app(SettlementRouter(card_rail=_RadarBlocks(), max_live_card=5))
    adapter = adapter_for(app)
    r = await adapter.submit_payment(payment(live_pan(), T0, key="s-1"))
    assert r.status == PaymentStatus.RAIL_DECLINED and r.decision == Decision.APPROVE
    assert r.settlement is not None and r.settlement.detail == {"radar": "block"}
    await adapter.aclose()


async def test_invalid_ruleset_reset_is_rejected_and_state_kept() -> None:
    app = create_app()
    adapter = adapter_for(app)
    before = (await adapter.client.get("/health")).json()
    with pytest.raises(TargetHTTPError) as err:
        await adapter.reset("run-x", {"rules": [{"id": "x", "type": "nope"}]})
    assert err.value.status_code == 422
    after = (await adapter.client.get("/health")).json()
    assert after == before and after["status"] == "ok"
    await adapter.aclose()


async def test_dry_run_adapter_sends_nothing() -> None:
    dry = DryRunAdapter()
    ruleset = load_ruleset("config/fraud_rules.yaml")
    assert await dry.reset("run-d", ruleset) == ruleset_hash(ruleset)
    r = await dry.submit_payment(payment(live_pan(), T0, key="d-1"))
    assert r.status == PaymentStatus.ERROR and r.decision is None and r.reason_code == "DRY_RUN"
    acct = await dry.create_account(AccountCreateRequest(
        email="x@example.com", name="X", country="IT", device_id="d", ip="192.0.2.1", ip_country="IT", timestamp=T0,
    ))
    assert acct.account_id.startswith("dry_")
