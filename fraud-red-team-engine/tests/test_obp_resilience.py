"""OBP rail failure paths (fake sandbox, no network): no repeated logins, single re-login on 401,
technical errors kept apart from bank refusals, rail switched off for the rest of the run."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from fraud_redteam.models import BankPayload, SettlementRequest
from fraud_redteam.safety import build_client, load_safety_config
from fraud_redteam.safety.audit import redact
from fraud_redteam.settlement.base import SettlementRouter
from fraud_redteam.settlement.obp_rail import OBPRail, OBPSettings

BASE = "https://apisandbox.openbankproject.com"
LOGIN = "/my/logins/direct"
ACCOUNTS = [
    {"id": "merchant-1", "bank_id": "test-bank", "label": "merchant"},
    {"id": "payer-1", "bank_id": "test-bank", "label": "payer A"},
    {"id": "payer-2", "bank_id": "test-bank", "label": "payer B"},
]


class FakeOBP:
    """Scriptable sandbox: login responses and transaction-request responses are queues."""

    def __init__(
        self,
        *,
        logins: list[int | Exception] | None = None,
        tr_statuses: list[int | Exception] | None = None,
        accounts: list[dict] | None = None,
        tr_body: dict | None = None,
        challenge_status: int = 202,
    ) -> None:
        self.logins = list(logins or [201])
        self.tr_statuses = list(tr_statuses or [])
        self.accounts = ACCOUNTS if accounts is None else accounts
        self.tr_body = tr_body or {"id": "tr-1", "status": "COMPLETED", "transaction_ids": ["t-1"]}
        self.challenge_status = challenge_status
        self.calls: list[tuple[str, str]] = []
        self.token_no = 0

    def count(self, kind: str) -> int:
        return sum(1 for k, _ in self.calls if k == kind)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == LOGIN:
            self.calls.append(("login", path))
            outcome = self.logins.pop(0) if len(self.logins) > 1 else self.logins[0]
            if isinstance(outcome, Exception):
                raise outcome
            if outcome in (200, 201):
                self.token_no += 1
                return httpx.Response(outcome, json={"token": f"tok{self.token_no}"})
            return httpx.Response(outcome, json={"message": "OBP-20004: Invalid login credentials."})
        # Like the real sandbox: only the latest issued token is accepted.
        if request.headers.get("DirectLogin") != f'token="tok{self.token_no}"':
            self.calls.append(("stale", path))
            return httpx.Response(401, json={"message": "OBP-20001: User not logged in."})
        if path.endswith("/my/accounts"):
            self.calls.append(("accounts", path))
            return httpx.Response(200, json={"accounts": self.accounts})
        if path.endswith("/transaction-requests"):
            self.calls.append(("tr", path))
            status = self.tr_statuses.pop(0) if self.tr_statuses else 201
            if isinstance(status, Exception):
                raise status
            if status != 201:
                return httpx.Response(status, json={"message": f"OBP-error {status}"})
            return httpx.Response(201, json=self.tr_body)
        if path.endswith("/challenge"):
            self.calls.append(("challenge", path))
            assert json.loads(request.content)["answer"] == "123"
            if self.challenge_status != 202:
                return httpx.Response(self.challenge_status, json={"message": "OBP-35059: challenge failed"})
            return httpx.Response(202, json={"id": "tr-2", "status": "COMPLETED", "transaction_ids": ["t-2"]})
        return httpx.Response(404, json={"message": "not found"})


def yielding(fake: FakeOBP):
    """Async handler that yields to the event loop first, so concurrent settles really interleave."""

    async def handler(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0)
        return fake(request)

    return handler


def make_rail(fake: FakeOBP, *, concurrent: bool = False, **settings_kw: object) -> OBPRail:
    transport = httpx.MockTransport(yielding(fake) if concurrent else fake)
    client = build_client(load_safety_config(), "obp", base_url=BASE, inner=transport)
    s = OBPSettings(base_url=BASE, consumer_key="ck", username="u", password="p", **settings_kw)  # type: ignore[arg-type]
    return OBPRail(client, s)


def make_router(rail: OBPRail, warnings: list[tuple[str, str]], max_live: int = 8) -> SettlementRouter:
    return SettlementRouter(bank_rail=rail, max_live_bank=max_live, on_rail_unavailable=lambda r, why: warnings.append((r, why)))


def req(i: int = 1, amount_minor: int = 2500) -> SettlementRequest:
    return SettlementRequest(
        payment_id=f"pay_{i:06d}", idempotency_key=f"run-{i}", method="bank_transfer", amount_minor=amount_minor,
        currency="EUR", bank=BankPayload(account_number=f"SIM{i:010d}", country="IT"), description="t",
        metadata={"run_id": "run"},
    )


async def settle_many(router: SettlementRouter, n: int) -> list:
    return [await router.settle(req(i)) for i in range(1, n + 1)]


async def test_refused_login_is_tried_once_per_run_then_simulated() -> None:
    fake = FakeOBP(logins=[401])
    warnings: list[tuple[str, str]] = []
    results = await settle_many(make_router(make_rail(fake), warnings), 6)
    assert fake.count("login") == 1  # never retried: failed logins lock the sandbox user
    assert fake.count("tr") == 0
    assert all(r.rail == "simulated" and r.status == "settled" and not r.live for r in results)
    assert "DirectLogin failed (401)" in results[0].detail["live_unavailable"]
    assert len(warnings) == 1 and warnings[0][0] == "obp"


async def test_network_error_at_login_switches_rail_off() -> None:
    fake = FakeOBP(logins=[httpx.ConnectError("boom")])
    warnings: list[tuple[str, str]] = []
    results = await settle_many(make_router(make_rail(fake), warnings), 3)
    assert fake.count("login") == 1
    assert all(r.rail == "simulated" for r in results) and len(warnings) == 1


async def test_password_with_comma_never_reaches_obp() -> None:
    fake = FakeOBP()
    warnings: list[tuple[str, str]] = []
    rail = make_rail(fake)
    rail.settings.password = rail.api.s.password = "ab,cd"
    results = await settle_many(make_router(rail, warnings), 3)
    assert fake.calls == [] and all(r.rail == "simulated" for r in results)
    assert "comma" in warnings[0][1]


async def test_missing_accounts_switch_rail_off_after_one_lookup() -> None:
    fake = FakeOBP(accounts=[ACCOUNTS[0]])
    warnings: list[tuple[str, str]] = []
    results = await settle_many(make_router(make_rail(fake), warnings), 4)
    assert fake.count("login") == 1 and fake.count("accounts") == 1 and fake.count("tr") == 0
    assert all(r.rail == "simulated" for r in results) and "obp-setup" in warnings[0][1]


async def test_malformed_configured_account_switches_rail_off() -> None:
    fake = FakeOBP()
    warnings: list[tuple[str, str]] = []
    rail = make_rail(fake, merchant_account="no-slash", payer_accounts=["test-bank/payer-1"])
    results = await settle_many(make_router(rail, warnings), 3)
    assert fake.count("tr") == 0 and fake.count("login") == 1
    assert all(r.rail == "simulated" for r in results) and "malformed" in warnings[0][1]


async def test_401_mid_run_logs_in_again_once_and_retries() -> None:
    fake = FakeOBP(logins=[201, 201], tr_statuses=[201, 401, 201])
    warnings: list[tuple[str, str]] = []
    results = await settle_many(make_router(make_rail(fake), warnings), 2)
    assert [r.status for r in results] == ["settled", "settled"] and all(r.live for r in results)
    assert fake.count("login") == 2 and fake.count("tr") == 3
    assert fake.count("stale") == 0  # the retry carries the new token, not the refused one
    assert warnings == []


async def test_expired_token_is_replaced_without_scripted_status() -> None:
    fake = FakeOBP(logins=[201, 201])
    rail = make_rail(fake)
    router = make_router(rail, [])
    assert (await router.settle(req(1))).status == "settled"
    fake.token_no += 1  # the sandbox invalidates the token (expiry)
    result = await router.settle(req(2))
    assert result.status == "settled" and fake.count("login") == 2 and fake.count("stale") == 1


async def test_concurrent_first_settles_send_a_single_refused_login() -> None:
    fake = FakeOBP(logins=[401])
    warnings: list[tuple[str, str]] = []
    router = make_router(make_rail(fake, concurrent=True), warnings)
    results = await asyncio.gather(*(router.settle(req(i)) for i in range(1, 5)))
    assert fake.count("login") == 1
    assert all(r.rail == "simulated" for r in results) and len(warnings) == 1


async def test_concurrent_401s_share_one_relogin() -> None:
    fake = FakeOBP(logins=[201, 201])
    router = make_router(make_rail(fake, concurrent=True), [])
    assert (await router.settle(req(1))).status == "settled"
    fake.token_no += 1  # token expires while 3 transfers are in flight
    results = await asyncio.gather(*(router.settle(req(i)) for i in range(2, 5)))
    assert [r.status for r in results] == ["settled"] * 3 and fake.count("login") == 2


async def test_relogin_network_error_switches_rail_off() -> None:
    fake = FakeOBP(logins=[201, httpx.ConnectError("down")], tr_statuses=[401])
    warnings: list[tuple[str, str]] = []
    results = await settle_many(make_router(make_rail(fake), warnings), 3)
    assert fake.count("login") == 2  # the original login and one failed re-login, never more
    assert all(r.rail == "simulated" for r in results) and len(warnings) == 1


async def test_transient_failures_mid_run_leave_the_rail_on() -> None:
    fake = FakeOBP(tr_statuses=[503, httpx.ReadTimeout("slow"), 201])
    warnings: list[tuple[str, str]] = []
    results = await settle_many(make_router(make_rail(fake), warnings), 3)
    assert [(r.rail, r.status) for r in results] == [("obp", "error"), ("obp", "error"), ("obp", "settled")]
    assert all(r.live for r in results) and warnings == [] and fake.count("login") == 1


async def test_challenge_401_with_refused_relogin_keeps_the_live_transfer() -> None:
    fake = FakeOBP(
        logins=[201, 401], tr_body={"id": "tr-2", "status": "INITIATED", "challenges": [{"id": "ch-1"}]},
        challenge_status=401,
    )
    warnings: list[tuple[str, str]] = []
    router = make_router(make_rail(fake), warnings)
    first = await router.settle(req(1, amount_minor=150_000))
    assert (first.rail, first.status, first.ref, first.live) == ("obp", "error", "tr-2", True)
    assert "DirectLogin failed (401)" in first.detail["challenge_error"]
    later = await settle_many(router, 2)
    assert all(r.rail == "simulated" for r in later)
    assert fake.count("login") == 2 and len(warnings) == 1


async def test_all_owned_accounts_listed_as_payers_gives_a_clear_reason() -> None:
    warnings: list[tuple[str, str]] = []
    rail = make_rail(FakeOBP(), payer_accounts=[f"test-bank/{a['id']}" for a in ACCOUNTS])
    await make_router(rail, warnings).settle(req())
    assert "no owned OBP account left for the merchant" in warnings[0][1]


async def test_401_and_refused_relogin_switch_rail_off() -> None:
    fake = FakeOBP(logins=[201, 401], tr_statuses=[401])
    warnings: list[tuple[str, str]] = []
    results = await settle_many(make_router(make_rail(fake), warnings), 4)
    assert fake.count("login") == 2  # the original login and the single re-login
    assert fake.count("tr") == 1
    assert all(r.rail == "simulated" for r in results) and len(warnings) == 1


@pytest.mark.parametrize(("http_status", "expected"), [
    (400, "rail_declined"), (409, "rail_declined"), (422, "rail_declined"),
    (403, "error"), (404, "error"), (429, "error"), (500, "error"), (503, "error"),
])
async def test_technical_failures_are_errors_not_bank_refusals(http_status: int, expected: str) -> None:
    fake = FakeOBP(tr_statuses=[http_status])
    result = await make_router(make_rail(fake), []).settle(req())
    assert result.rail == "obp" and result.live and result.status == expected
    assert result.detail["http_status"] == http_status


async def test_persistent_401_after_fresh_login_is_an_error() -> None:
    fake = FakeOBP(logins=[201, 201], tr_statuses=[401, 401])
    warnings: list[tuple[str, str]] = []
    result = await make_router(make_rail(fake), warnings).settle(req())
    assert result.rail == "obp" and result.status == "error" and fake.count("login") == 2
    assert warnings == []


async def test_challenge_list_shape_is_answered() -> None:
    fake = FakeOBP(tr_body={"id": "tr-2", "status": "INITIATED", "challenges": [{"id": "ch-1", "allowed_attempts": 3}]})
    result = await make_router(make_rail(fake), []).settle(req(amount_minor=150_000))
    assert result.status == "settled" and result.ref == "tr-2" and result.detail["challenge_required"]


@pytest.mark.parametrize(("challenge_status", "expected"), [(400, "rail_declined"), (403, "error")])
async def test_challenge_failure_mapping(challenge_status: int, expected: str) -> None:
    fake = FakeOBP(
        tr_body={"id": "tr-2", "status": "INITIATED", "challenges": [{"id": "ch-1"}]}, challenge_status=challenge_status,
    )
    result = await make_router(make_rail(fake), []).settle(req(amount_minor=150_000))
    assert result.status == expected and result.ref == "tr-2" and result.detail["challenge_http_status"] == challenge_status


async def test_payer_accounts_alone_are_honoured() -> None:
    rail = make_rail(FakeOBP(), payer_accounts=["test-bank/payer-2"])
    results = await settle_many(make_router(rail, []), 4)
    assert all(r.status == "settled" for r in results)
    assert {r.detail["payer"] for r in results} == {"test-bank/payer-2"}
    assert {r.detail["payee"] for r in results} == {"test-bank/merchant-1"}


async def test_configured_payer_that_is_the_first_owned_account_is_not_the_merchant() -> None:
    rail = make_rail(FakeOBP(), payer_accounts=["test-bank/merchant-1"])
    results = await settle_many(make_router(rail, []), 3)
    assert {r.detail["payer"] for r in results} == {"test-bank/merchant-1"}
    assert {r.detail["payee"] for r in results} == {"test-bank/payer-1"}  # never a self-transfer


async def test_live_budget_still_caps_calls() -> None:
    fake = FakeOBP()
    results = await settle_many(make_router(make_rail(fake), [], max_live=2), 5)
    assert fake.count("tr") == 2
    assert [r.live for r in results] == [True, True, False, False, False]


async def test_build_settlement_turns_switch_off_into_a_run_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    from fraud_redteam.models import RailConfig, SettlementConfig
    from fraud_redteam.orchestrator.settlement_setup import build_settlement

    for k, v in {"OBP_BASE_URL": BASE, "OBP_CONSUMER_KEY": "ck", "OBP_USERNAME": "u", "OBP_PASSWORD": "p"}.items():
        monkeypatch.setenv(k, v)
    warnings: list[str] = []
    router, clients = build_settlement(
        load_safety_config(), SettlementConfig(stripe=RailConfig(enabled=False), obp=RailConfig(enabled=True, max_live_calls=8)), warn=warnings.append,
    )
    try:
        fake = FakeOBP(logins=[401])
        router.bank_rail.api.client = build_client(load_safety_config(), "obp", base_url=BASE, inner=httpx.MockTransport(fake))
        await settle_many(router, 3)
    finally:
        for c in clients:
            await c.aclose()
    assert fake.count("login") == 1
    assert len(warnings) == 1 and warnings[0].startswith("obp rail switched off for the rest of the run")


def test_redact_hides_directlogin_credentials() -> None:
    header = 'DirectLogin username="alice", password="s3cret!x", consumer_key="ck123456"'
    out = redact(header)
    assert "s3cret!x" not in out and "ck123456" not in out and 'username="alice"' in out
    assert redact('token="eyJabc.def.ghi"') == 'token="[REDACTED]"'
    assert redact({"DirectLogin": header}) == {"DirectLogin": "[REDACTED]"}
    assert redact("max_tokens=5 token_budget=3") == "max_tokens=5 token_budget=3"
