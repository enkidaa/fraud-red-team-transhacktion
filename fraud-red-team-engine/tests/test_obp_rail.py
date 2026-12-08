"""OBP rail against a fake sandbox (httpx.MockTransport): no network."""

from __future__ import annotations

import json

import httpx
import pytest

from fraud_redteam.models import BankPayload, SettlementRequest
from fraud_redteam.safety import TargetNotAllowed, build_client, load_safety_config
from fraud_redteam.settlement.obp_rail import OBPRail, OBPSettings, obp_setup, obp_smoke

BASE = "https://apisandbox.openbankproject.com"


def settings(**kw: object) -> OBPSettings:
    return OBPSettings(base_url=BASE, consumer_key="ck", username="u", password="p", **kw)  # type: ignore[arg-type]


def fake_obp(threshold_eur: float = 1000.0, fail_amount: str | None = None) -> tuple[httpx.MockTransport, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        path = request.url.path
        if path == "/my/logins/direct":
            assert 'consumer_key="ck"' in request.headers["DirectLogin"]
            return httpx.Response(201, json={"token": "tok"})
        assert request.headers["DirectLogin"] == 'token="tok"'
        if path.endswith("/my/accounts"):
            return httpx.Response(200, json={"accounts": [
                {"id": "merchant-1", "bank_id": "test-bank", "label": "merchant"},
                {"id": "payer-1", "bank_id": "test-bank", "label": "payer A"},
                {"id": "payer-2", "bank_id": "test-bank", "label": "payer B"},
            ]})
        if path.endswith("/account"):
            return httpx.Response(200, json={"balance": {"currency": "EUR", "amount": "500.00"}})
        if path.endswith("/transaction-requests"):
            body = json.loads(request.content)
            amount = body["value"]["amount"]
            if amount == fail_amount:
                return httpx.Response(400, json={"code": 400, "message": "OBP-40001: insufficient funds"})
            if float(amount) > threshold_eur:
                return httpx.Response(201, json={"id": "tr-2", "status": "INITIATED", "challenge": {"id": "ch-1"}, "transaction_ids": []})
            return httpx.Response(201, json={"id": "tr-1", "status": "COMPLETED", "transaction_ids": ["t-1"]})
        if path.endswith("/challenge"):
            assert json.loads(request.content) == {"id": "ch-1", "answer": "123"}
            return httpx.Response(202, json={"id": "tr-2", "status": "COMPLETED", "transaction_ids": ["t-2"]})
        return httpx.Response(404, json={"message": "not found"})

    return httpx.MockTransport(handler), seen


def req(amount_minor: int, account: str = "SIM0000000001") -> SettlementRequest:
    return SettlementRequest(
        payment_id="pay_000001", idempotency_key="run-1", method="bank_transfer", amount_minor=amount_minor,
        currency="EUR", bank=BankPayload(account_number=account, country="IT"), description="t",
        metadata={"run_id": "run"},
    )


async def test_completed_below_threshold() -> None:
    transport, seen = fake_obp()
    client = build_client(load_safety_config(), "obp", base_url=BASE, inner=transport)
    result = await OBPRail(client, settings()).settle(req(2500))
    assert result.status == "settled" and result.ref == "tr-1" and result.live
    assert result.detail["payee"] == "test-bank/merchant-1"
    tr_call = next(r for r in seen if r.url.path.endswith("/transaction-requests"))
    assert "/obp/v5.1.0/banks/test-bank/accounts/payer-" in tr_call.url.path
    assert json.loads(tr_call.content)["value"] == {"currency": "EUR", "amount": "25.00"}


async def test_challenge_answered_above_threshold() -> None:
    transport, _ = fake_obp(threshold_eur=1000)
    client = build_client(load_safety_config(), "obp", base_url=BASE, inner=transport)
    result = await OBPRail(client, settings()).settle(req(150_000))
    assert result.status == "settled" and result.detail["challenge_required"] is True


async def test_rail_declined_on_4xx() -> None:
    transport, _ = fake_obp(fail_amount="10.00")
    client = build_client(load_safety_config(), "obp", base_url=BASE, inner=transport)
    result = await OBPRail(client, settings()).settle(req(1000))
    assert result.status == "rail_declined" and "insufficient" in result.detail["error"]


async def test_payer_mapping_is_deterministic() -> None:
    transport, _ = fake_obp()
    client = build_client(load_safety_config(), "obp", base_url=BASE, inner=transport)
    rail = OBPRail(client, settings())
    a = await rail.settle(req(1000, "SIM123"))
    b = await rail.settle(req(1000, "SIM123"))
    assert a.detail["payer"] == b.detail["payer"]


async def test_smoke_reads_accounts() -> None:
    transport, _ = fake_obp()
    client = build_client(load_safety_config(), "obp", base_url=BASE, inner=transport)
    out = await obp_smoke(client, settings())
    assert out["login"] == "ok" and len(out["accounts"]) == 3 and out["accounts"][0]["balance"] == "500.00"


async def test_login_falls_back_to_versioned_path() -> None:
    paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        if request.url.path == "/my/logins/direct":
            return httpx.Response(404, json={"message": "not found"})
        if request.url.path == "/obp/v6.0.0/my/logins/direct":
            return httpx.Response(201, json={"token": "tok"})
        return httpx.Response(200, json={"accounts": []})

    client = build_client(load_safety_config(), "obp", base_url=BASE, inner=httpx.MockTransport(handler))
    out = await obp_smoke(client, settings())
    assert out["login"] == "ok" and paths[:2] == ["/my/logins/direct", "/obp/v6.0.0/my/logins/direct"]


async def test_setup_creates_only_missing_accounts() -> None:
    created: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/my/logins/direct":
            return httpx.Response(201, json={"token": "tok"})
        if path.endswith("/my/accounts"):
            return httpx.Response(200, json={"accounts": [{"id": "existing", "bank_id": "test-bank", "label": "mine"}]})
        if path.endswith("/users/current"):
            return httpx.Response(200, json={"user_id": "user-1"})
        if path == "/obp/v5.1.0/banks/test-bank/accounts" and request.method == "POST":
            body = json.loads(request.content)
            assert body["user_id"] == "user-1" and body["balance"]["amount"] == "0"
            created.append(body)
            return httpx.Response(201, json={"account_id": f"new-{len(created)}", "bank_id": "test-bank"})
        return httpx.Response(404, json={"message": "not found"})

    client = build_client(load_safety_config(), "obp", base_url=BASE, inner=httpx.MockTransport(handler))
    out = await obp_setup(client, settings(), "test-bank", total=3)
    assert out["already_owned"] == ["test-bank/existing"]
    assert [c["account"] for c in out["created"]] == ["test-bank/new-1", "test-bank/new-2"]


async def test_password_with_comma_refused_before_any_request() -> None:
    seen: list[httpx.Request] = []
    transport = httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(500))
    client = build_client(load_safety_config(), "obp", base_url=BASE, inner=transport)
    s = OBPSettings(base_url=BASE, consumer_key="ck", username="u", password="ab,cd")
    with pytest.raises(Exception, match="comma"):
        await obp_smoke(client, s)
    assert seen == []


def test_other_hosts_blocked() -> None:
    with pytest.raises(TargetNotAllowed):
        build_client(load_safety_config(), "obp", base_url="https://obp.example.org")
