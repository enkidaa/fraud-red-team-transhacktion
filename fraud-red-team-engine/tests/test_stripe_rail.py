"""Stripe card rail against a fake Stripe API (httpx.MockTransport): no network.

The last test is a live test-mode check, skipped unless FRAUD_REDTEAM_LIVE_STRIPE=1
(it creates 3 PaymentIntents on the Stripe test account in the project .env).
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Callable
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest

from fraud_redteam.models import BankPayload, CardInfo, SettlementRequest
from fraud_redteam.safety import LiveKeyFound, build_client, load_safety_config
from fraud_redteam.settlement import stripe_rail
from fraud_redteam.settlement.stripe_rail import (
    ALLOWED_TEST_TOKENS,
    DECLINE_TOKEN,
    StripeLiveModeDetected,
    StripeRail,
    safe_metadata,
    stripe_smoke,
    token_for_card,
)

ROOT = Path(__file__).resolve().parents[1]
BASE = "https://api.stripe.com:443"
KEY = "sk_test_" + "x" * 24  # fake, never sent anywhere

Handler = Callable[[httpx.Request], httpx.Response]


def card(brand: str = "visa", funding: str = "credit", live: bool = True, country: str = "IT") -> CardInfo:
    return CardInfo(bin="990001", last4="1234", brand=brand, country=country, funding=funding, issuer_live=live)


def req(c: CardInfo | None = None, **kw: object) -> SettlementRequest:
    data: dict[str, object] = dict(
        payment_id="pay_000001", idempotency_key="run-1:pay_000001", method="card", amount_minor=4999,
        currency="EUR", card=c or card(), description="order 1",
        metadata={"run_id": "run-1", "ip_country": "IT", "device_hash": "abc123",
                  "email": "a@example.com", "pan": "9900011234567890", "bad key!": "x"},
    )
    data.update(kw)
    return SettlementRequest(**data)  # type: ignore[arg-type]


def client_for(handler: Handler) -> httpx.AsyncClient:
    cfg = load_safety_config(ROOT / "config" / "safety.yaml")
    return build_client(cfg, "stripe", base_url=BASE, inner=httpx.MockTransport(handler))


def form(request: httpx.Request) -> dict[str, list[str]]:
    return parse_qs(request.content.decode())


def pi(status: str, *, outcome: dict | None = None, next_action: dict | None = None, livemode: bool = False) -> dict:
    charge = {"id": "ch_1", "object": "charge", "outcome": outcome} if outcome is not None else None
    return {"id": "pi_1", "object": "payment_intent", "status": status, "livemode": livemode,
            "latest_charge": charge, "next_action": next_action, "review": None}


AUTHORIZED = {"type": "authorized", "network_status": "approved_by_network", "risk_level": "normal",
              "risk_score": 12, "seller_message": "Payment complete.", "reason": None}


# -- key check and token allow-list ------------------------------------------


@pytest.mark.parametrize("key", ["sk_live_abc", "rk_live_abc", "pk_test_abc", "", "sktest"])
def test_refuses_non_test_keys(key: str) -> None:
    with pytest.raises(LiveKeyFound) as exc:
        StripeRail(client_for(lambda r: httpx.Response(500)), key)
    assert key not in str(exc.value) or key == ""


@pytest.mark.parametrize("key", ["sk_test_abc", "rk_test_abc"])
def test_accepts_test_keys_and_hides_them(key: str) -> None:
    rail = StripeRail(client_for(lambda r: httpx.Response(500)), key)
    assert key not in repr(rail)


@pytest.mark.parametrize(
    ("c", "token"),
    [
        (card("visa", "credit"), "pm_card_visa"),
        (card("visa", "debit"), "pm_card_visa_debit"),
        (card("visa", "prepaid"), "pm_card_visa"),
        (card("mastercard", "credit"), "pm_card_mastercard"),
        (card("mastercard", "debit"), "pm_card_mastercard_debit"),
        (card("Mastercard", "prepaid"), "pm_card_mastercard_prepaid"),
        (card("unionpay", "credit"), "pm_card_visa"),
        (card("visa", "credit", live=False), DECLINE_TOKEN),
        (card("mastercard", "debit", live=False, country="US"), DECLINE_TOKEN),
    ],
)
def test_token_mapping(c: CardInfo, token: str) -> None:
    assert token_for_card(c) == token
    assert token in ALLOWED_TEST_TOKENS
    assert all(t.startswith("pm_card_") for t in ALLOWED_TEST_TOKENS)


def test_token_not_in_allow_list_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(stripe_rail._LIVE_TOKENS, ("visa", "credit"), "pm_card_threeDSecure2Required")
    with pytest.raises(ValueError):
        token_for_card(card("visa", "credit"))


def test_metadata_is_opaque() -> None:
    md = safe_metadata(req().metadata, "pay_000001")
    assert md == {"payment_id": "pay_000001", "source": "fraud-redteam", "run_id": "run-1",
                  "ip_country": "IT", "device_hash": "abc123"}


# -- mapping branches -----------------------------------------------------------


async def test_succeeded_is_settled_and_request_is_safe() -> None:
    seen: list[httpx.Request] = []

    def handler(r: httpx.Request) -> httpx.Response:
        seen.append(r)
        return httpx.Response(200, json=pi("succeeded", outcome=AUTHORIZED))

    rail = StripeRail(client_for(handler), KEY)
    res = await rail.settle(req())
    assert (res.rail, res.status, res.ref, res.live) == ("stripe", "settled", "pi_1", True)
    assert res.detail["payment_intent"] == "pi_1"
    assert res.detail["status"] == "succeeded"
    assert res.detail["outcome_type"] == "authorized"
    assert res.detail["risk_level"] == "normal"
    assert res.detail["risk_score"] == 12
    assert res.detail["seller_message"] == "Payment complete."
    assert res.detail["decline_code"] is None

    (r,) = seen
    assert r.method == "POST" and r.url.path == "/v1/payment_intents"
    assert r.headers["Authorization"] == f"Bearer {KEY}"
    assert r.headers["Idempotency-Key"] == "run-1:pay_000001"
    f = form(r)
    assert f["amount"] == ["4999"] and f["currency"] == ["eur"]
    assert f["payment_method"] == ["pm_card_visa"] and f["confirm"] == ["true"]
    assert f["automatic_payment_methods[allow_redirects]"] == ["never"]
    assert f["expand[]"] == ["latest_charge"]
    assert "payment_method_types[]" not in f
    assert f["metadata[payment_id]"] == ["pay_000001"] and f["metadata[ip_country]"] == ["IT"]
    body = r.content.decode()
    assert "990001" not in body and "1234" not in body and "example.com" not in body
    assert "9900011234567890" not in body


async def test_risk_score_absent_is_omitted() -> None:
    outcome = {k: v for k, v in AUTHORIZED.items() if k != "risk_score"}
    rail = StripeRail(client_for(lambda r: httpx.Response(200, json=pi("succeeded", outcome=outcome))), KEY)
    res = await rail.settle(req())
    assert res.status == "settled" and "risk_score" not in res.detail


async def test_latest_charge_as_id_is_fetched() -> None:
    def handler(r: httpx.Request) -> httpx.Response:
        if r.method == "GET":
            assert r.url.path == "/v1/charges/ch_9"
            return httpx.Response(200, json={"id": "ch_9", "outcome": AUTHORIZED})
        return httpx.Response(200, json=pi("succeeded") | {"latest_charge": "ch_9"})

    res = await StripeRail(client_for(handler), KEY).settle(req())
    assert res.status == "settled" and res.detail["charge"] == "ch_9" and res.detail["outcome_type"] == "authorized"


async def test_requires_action_is_cancelled_and_rail_declined() -> None:
    seen: list[httpx.Request] = []

    def handler(r: httpx.Request) -> httpx.Response:
        seen.append(r)
        if r.url.path.endswith("/cancel"):
            return httpx.Response(200, json=pi("canceled"))
        return httpx.Response(200, json=pi("requires_action", next_action={"type": "use_stripe_sdk"}))

    res = await StripeRail(client_for(handler), KEY).settle(req())
    assert res.status == "rail_declined" and res.ref == "pi_1"
    assert res.detail["reason"] == "3ds_not_completed"
    assert res.detail["status"] == "requires_action" and res.detail["requires_action"] is True
    assert res.detail["cancel_status"] == "canceled"
    cancel = seen[-1]
    assert cancel.url.path == "/v1/payment_intents/pi_1/cancel"
    assert form(cancel) == {"cancellation_reason": ["abandoned"]}
    assert cancel.headers["Idempotency-Key"] == "run-1:pay_000001-cancel"


def card_error(charge: dict | str | None, decline_code: str | None = "generic_decline", code: str = "card_declined") -> dict:
    return {"error": {
        "type": "card_error", "code": code, "decline_code": decline_code, "message": "Your card was declined.",
        "charge": "ch_2",
        "payment_intent": {"id": "pi_2", "status": "requires_payment_method", "livemode": False, "latest_charge": charge},
    }}


async def test_radar_block_is_rail_declined() -> None:
    def handler(r: httpx.Request) -> httpx.Response:
        if r.method == "GET":
            assert r.url.path == "/v1/charges/ch_2"
            return httpx.Response(200, json={"id": "ch_2", "outcome": {
                "type": "blocked", "network_status": "not_sent_to_network", "reason": "highest_risk_level",
                "risk_level": "highest", "seller_message": "Stripe blocked this payment as too risky."}})
        return httpx.Response(402, json=card_error("ch_2", decline_code="fraudulent"))

    res = await StripeRail(client_for(handler), KEY).settle(req())
    assert res.status == "rail_declined" and res.ref == "pi_2" and res.live
    assert res.detail["outcome_type"] == "blocked" and res.detail["risk_level"] == "highest"
    assert res.detail["reason"] == "radar_blocked" and res.detail["decline_code"] == "fraudulent"


async def test_issuer_decline_with_expanded_charge() -> None:
    charge = {"id": "ch_2", "outcome": {"type": "issuer_declined", "network_status": "declined_by_network",
                                        "reason": "generic_decline", "risk_level": "normal",
                                        "seller_message": "The bank did not return any further details."}}
    seen: list[httpx.Request] = []

    def handler(r: httpx.Request) -> httpx.Response:
        seen.append(r)
        return httpx.Response(402, json=card_error(charge))

    res = await StripeRail(client_for(handler), KEY).settle(req(card(live=False)))
    assert res.status == "issuer_declined" and res.ref == "pi_2"
    assert res.detail["decline_code"] == "generic_decline" and res.detail["outcome_type"] == "issuer_declined"
    assert res.detail["status"] == "requires_payment_method"
    assert form(seen[0])["payment_method"] == [DECLINE_TOKEN]
    assert len(seen) == 1  # charge already expanded: no extra GET


async def test_card_error_without_charge_is_not_assumed_radar() -> None:
    def handler(r: httpx.Request) -> httpx.Response:
        if r.method == "GET":
            return httpx.Response(403, json={"error": {"type": "invalid_request_error", "message": "no charge_read"}})
        return httpx.Response(402, json=card_error("ch_2", decline_code=None, code="expired_card"))

    res = await StripeRail(client_for(handler), KEY).settle(req())
    assert res.status == "issuer_declined"
    assert res.detail["decline_code"] == "expired_card" and res.detail["outcome_type"] is None
    assert res.detail["charge"] == "ch_2"


async def test_other_errors_map_to_error_without_leaking_key() -> None:
    body = {"error": {"type": "invalid_request_error", "code": "parameter_unknown",
                      "message": f"Invalid API Key provided: {KEY}"}}
    res = await StripeRail(client_for(lambda r: httpx.Response(400, json=body)), KEY).settle(req())
    assert res.status == "error" and res.live
    assert res.detail["http_status"] == 400 and res.detail["error_code"] == "parameter_unknown"
    assert KEY not in str(res.detail)


async def test_network_error_maps_to_error() -> None:
    def handler(r: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("boom", request=r)

    res = await StripeRail(client_for(handler), KEY).settle(req())
    assert res.status == "error" and res.detail["error"] == "ConnectError"


async def test_livemode_object_is_refused() -> None:
    rail = StripeRail(client_for(lambda r: httpx.Response(200, json=pi("succeeded", outcome=AUTHORIZED, livemode=True))), KEY)
    with pytest.raises(StripeLiveModeDetected):
        await rail.settle(req())


async def test_bank_transfer_is_not_sent() -> None:
    def handler(r: httpx.Request) -> httpx.Response:
        raise AssertionError("no request expected")

    bank_req = req(None, method="bank_transfer", card=None, bank=BankPayload(account_number="SIM1", country="IT"))
    res = await StripeRail(client_for(handler), KEY).settle(bank_req)
    assert res.status == "error" and not res.live


async def test_stripe_smoke() -> None:
    seen: list[httpx.Request] = []

    def handler(r: httpx.Request) -> httpx.Response:
        seen.append(r)
        return httpx.Response(200, json=pi("succeeded", outcome=AUTHORIZED))

    out = await stripe_smoke(client_for(handler), KEY)
    assert out["id"] == "pi_1" and out["status"] == "succeeded" and out["risk_level"] == "normal"
    f = form(seen[0])
    assert f["amount"] == ["100"] and f["currency"] == ["eur"] and f["payment_method"] == ["pm_card_visa"]


# -- live test mode (opt-in) ---------------------------------------------------


@pytest.mark.skipif(os.environ.get("FRAUD_REDTEAM_LIVE_STRIPE") != "1", reason="live Stripe test-mode check is opt-in")
async def test_live_stripe_test_mode() -> None:
    from dotenv import dotenv_values

    key = dotenv_values(ROOT / ".env").get("STRIPE_SECRET_KEY") or ""
    cfg = load_safety_config(ROOT / "config" / "safety.yaml")
    results: list[str] = []
    client = build_client(cfg, "stripe", base_url=BASE)
    rail = StripeRail(client, key)
    try:
        smoke = await stripe_smoke(client, key)
        results.append(f"smoke {smoke}")
        assert smoke["status"] == "succeeded", smoke

        run = uuid.uuid4().hex[:8]
        live = await rail.settle(req(card("mastercard", "credit"), idempotency_key=f"live-{run}-1",
                                     payment_id=f"pay_live_{run}", metadata={"run_id": f"live-{run}"}))
        results.append(f"live {live.status} {live.ref} {live.detail}")
        dead = await rail.settle(req(card("visa", "debit", live=False), idempotency_key=f"live-{run}-2",
                                     payment_id=f"pay_dead_{run}", metadata={"run_id": f"live-{run}"}))
        results.append(f"dead {dead.status} {dead.ref} {dead.detail}")
    finally:
        await rail.aclose()
        print("\n".join(results))
    assert live.status == "settled", live
    assert dead.status == "issuer_declined", dead
    assert dead.detail["decline_code"] == "generic_decline"
