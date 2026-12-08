from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from fraud_redteam.models import (
    AccountCreateRequest,
    AccountResponse,
    Address,
    CardPayload,
    Decision,
    PaymentRequest,
    PaymentResponse,
    PaymentStatus,
    StopReason,
    ThreeDSResult,
)
from fraud_redteam.safety import (
    AuditLog,
    LiveKeyFound,
    NonTestData,
    RunControl,
    StopRun,
    TargetNotAllowed,
    build_client,
    check_card,
    check_ip,
    load_safety_config,
    preflight,
    request_stop,
    scan_for_live_keys,
)
from fraud_redteam.safety.allowlist import check_target
from fraud_redteam.safety.guard import GuardedTarget
from fraud_redteam.simulation.cards import make_pan
from fraud_redteam.targets.base import TargetAdapter

PROJECT_ROOT = Path(__file__).resolve().parents[1]
# Built at runtime so no key-shaped literal sits in the repository.
FAKE_LIVE_KEY = "sk_" + "live_" + "0" * 24


@pytest.fixture(autouse=True)
def _project_cwd(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(PROJECT_ROOT)


async def test_allowlist_blocks_non_listed_origin_before_io() -> None:
    cfg = load_safety_config()
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"ok": True})

    with pytest.raises(TargetNotAllowed):
        build_client(cfg, "target", base_url="http://evil.example:80")
    with pytest.raises(TargetNotAllowed):
        check_target(cfg, "not-a-target")

    client = build_client(cfg, "target", base_url="http://mock.local:80", inner=httpx.MockTransport(handler))
    async with client:
        assert (await client.get("/health")).status_code == 200
        with pytest.raises(TargetNotAllowed):
            await client.get("http://evil.example/steal")
        with pytest.raises(TargetNotAllowed):
            await client.get("http://mock.local:8081/other-port")
    assert [str(r.url) for r in seen] == ["http://mock.local/health"]


def test_check_card_rejects_non_test_pan_without_number_in_message() -> None:
    real_looking = "4242424242424242"
    with pytest.raises(NonTestData) as exc:
        check_card(real_looking)
    assert real_looking not in str(exc.value)
    assert "4242" not in str(exc.value)
    assert check_card(make_pan("990001", 123))["country"] == "IT"


def test_check_ip_rejects_public_ip() -> None:
    with pytest.raises(NonTestData):
        check_ip("8.8.8.8")
    check_ip("203.0.113.5")


def test_preflight_detects_live_key_in_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert scan_for_live_keys(env={"STRIPE_SECRET_KEY": FAKE_LIVE_KEY}) == ["env:STRIPE_SECRET_KEY"]
    monkeypatch.setenv("FRT_TEST_SECRET", FAKE_LIVE_KEY)
    with pytest.raises(LiveKeyFound) as exc:
        preflight(config_dir=tmp_path)
    assert FAKE_LIVE_KEY not in str(exc.value)


def test_preflight_detects_live_key_in_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FRT_TEST_SECRET", raising=False)
    (tmp_path / "rails.yaml").write_text(f"key: {FAKE_LIVE_KEY}\n", encoding="utf-8")
    hits = scan_for_live_keys([tmp_path], env={})
    assert len(hits) == 1 and hits[0].startswith("file:")


def test_request_stop_writes_stop_file(tmp_path: Path) -> None:
    control = RunControl(tmp_path / "run-1", max_transactions=10, max_wall_clock_s=60, max_llm_calls=0)
    control.check()
    assert request_stop(None, tmp_path) == ["run-1"]
    assert (tmp_path / "run-1" / "STOP").exists()
    with pytest.raises(StopRun) as exc:
        control.check()
    assert exc.value.reason == StopReason.KILL_SWITCH


class _EchoTarget(TargetAdapter):
    name = "echo"
    base_url = "http://mock.local:80"

    def __init__(self) -> None:
        self.payments = 0

    async def reset(self, run_id: str, ruleset: dict[str, Any]) -> str:
        return "h"

    async def create_account(self, req: AccountCreateRequest) -> AccountResponse:
        return AccountResponse(account_id="acc_1", created_at=req.timestamp)

    async def submit_payment(self, req: PaymentRequest) -> PaymentResponse:
        self.payments += 1
        # A careless target echoing the PAN back must not leak it into the audit log.
        pan = req.card.pan.get_secret_value() if req.card else ""
        return PaymentResponse(payment_id="pay_1", status=PaymentStatus.APPROVED, decision=Decision.APPROVE,
                               reason_code=f"OK echo {pan}")

    async def complete_3ds(self, payment_id: str, result: ThreeDSResult) -> PaymentResponse:
        return PaymentResponse(payment_id=payment_id, status=PaymentStatus.APPROVED, reason_code="OK")


def _payment(pan: str, ip: str = "192.0.2.44") -> PaymentRequest:
    addr = Address(line1="Via Roma 1", city="Milano", postal_code="20100", country="IT")
    return PaymentRequest(
        idempotency_key="r-1", amount_minor=1999, method="card",
        card=CardPayload(pan=SecretStr(pan), exp_month=12, exp_year=2030),
        email="mario.rossi@example.com", device_id="dev-1", ip=ip, ip_country="IT",
        billing_address=addr, shipping_address=addr, timestamp=datetime(2026, 1, 5, 9, tzinfo=UTC),
    )


async def test_guarded_target_audit_has_no_pan(tmp_path: Path) -> None:
    cfg = load_safety_config()
    audit = AuditLog(tmp_path / "audit.jsonl", "run-x", "scn")
    control = RunControl(tmp_path, max_transactions=5, max_wall_clock_s=60, max_llm_calls=0)
    inner = _EchoTarget()
    guarded = GuardedTarget(inner, control, audit, cfg)
    pan = make_pan("990010", 424242)

    resp = await guarded.submit_payment(_payment(pan), agent_id="a-00")
    assert resp.status == PaymentStatus.APPROVED

    # Non-test data is refused before the adapter is called.
    with pytest.raises(NonTestData):
        await guarded.submit_payment(_payment(pan, ip="8.8.8.8"), agent_id="a-00")
    with pytest.raises(NonTestData):
        await guarded.submit_payment(_payment("4242424242424242"), agent_id="a-00")
    assert inner.payments == 1

    text = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert pan not in text
    assert "4242424242424242" not in text
    entry = json.loads(text.splitlines()[0])
    assert entry["event_type"] == "payment"
    assert entry["request"]["card"]["bin"] == "990010"
    assert entry["request"]["card"]["last4"] == pan[-4:]
