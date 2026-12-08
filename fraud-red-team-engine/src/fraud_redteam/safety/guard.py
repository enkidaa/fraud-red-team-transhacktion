"""GuardedTarget: the only target type the orchestrator accepts.

Every call goes through: kill switch / budget -> test-data checks -> audit -> adapter -> audit.
"""

from __future__ import annotations

from typing import Any

from fraud_redteam.models import (
    AccountCreateRequest,
    AccountResponse,
    PaymentRequest,
    PaymentResponse,
    ThreeDSResult,
)
from fraud_redteam.safety.allowlist import SafetyConfig
from fraud_redteam.safety.audit import AuditLog
from fraud_redteam.safety.control import RunControl
from fraud_redteam.safety.testdata import check_card, check_email, check_ip
from fraud_redteam.targets.base import TargetAdapter


def sanitize_payment(req: PaymentRequest) -> dict[str, Any]:
    """Payment as stored in logs: no PAN, only BIN and last 4."""
    data = req.model_dump(mode="json")
    if req.card is not None:
        pan = req.card.pan.get_secret_value()
        data["card"] = {"bin": pan[:6], "last4": pan[-4:], "exp_month": req.card.exp_month, "exp_year": req.card.exp_year}
    return data


class GuardedTarget:
    def __init__(
        self,
        inner: TargetAdapter,
        control: RunControl,
        audit: AuditLog,
        safety: SafetyConfig,
        *,
        dry_run: bool = False,
    ) -> None:
        self.inner = inner
        self.control = control
        self.audit = audit
        self.safety = safety
        self.dry_run = dry_run
        self.capabilities = inner.capabilities

    async def reset(self, run_id: str, ruleset: dict[str, Any]) -> str:
        self.control.check()
        loaded_hash = await self.inner.reset(run_id, ruleset)
        self.audit.write("target_reset", response={"rules_hash": loaded_hash})
        return loaded_hash

    async def create_account(self, req: AccountCreateRequest, *, agent_id: str | None = None) -> AccountResponse:
        self.control.check()
        check_email(req.email, self.safety.allowed_test_email_domains)
        check_ip(req.ip)
        safety_checks = {"email": "ok", "ip": "ok", "allowlist": "ok"}
        resp = await self.inner.create_account(req)
        self.audit.write(
            "create_account", agent_id=agent_id, sim_ts=req.timestamp,
            request=req.model_dump(mode="json"), response=resp.model_dump(mode="json"), safety=safety_checks,
        )
        return resp

    async def submit_payment(self, req: PaymentRequest, *, agent_id: str | None = None) -> PaymentResponse:
        self.control.check()
        if req.card is not None:
            check_card(req.card.pan.get_secret_value())
        check_email(req.email, self.safety.allowed_test_email_domains)
        check_ip(req.ip)
        safety_checks = {"card": "ok" if req.card else "n/a", "email": "ok", "ip": "ok", "allowlist": "ok"}
        self.control.consume_transaction()
        resp = await self.inner.submit_payment(req)
        self.audit.write(
            "payment", agent_id=agent_id, sim_ts=req.timestamp,
            request=sanitize_payment(req), response=resp.model_dump(mode="json"),
            decision=resp.decision.value if resp.decision else None, safety=safety_checks,
        )
        return resp

    async def complete_3ds(self, payment_id: str, result: ThreeDSResult, *, agent_id: str | None = None) -> PaymentResponse:
        self.control.check()
        resp = await self.inner.complete_3ds(payment_id, result)
        self.audit.write(
            "three_ds_result", agent_id=agent_id, sim_ts=result.timestamp,
            request={"payment_id": payment_id, **result.model_dump(mode="json")},
            response=resp.model_dump(mode="json"), decision=resp.decision.value if resp.decision else None,
        )
        return resp

    async def aclose(self) -> None:
        await self.inner.aclose()
