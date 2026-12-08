"""Dry-run adapter: sends nothing, answers every payment with status ERROR / DRY_RUN."""

from __future__ import annotations

from typing import Any

from fraud_redteam.mock_checkout.fraud_engine.rules import ruleset_hash
from fraud_redteam.models import (
    AccountCreateRequest,
    AccountResponse,
    PaymentRequest,
    PaymentResponse,
    PaymentStatus,
    ThreeDSResult,
)
from fraud_redteam.targets.base import TargetAdapter, TargetCapabilities


class DryRunAdapter(TargetAdapter):
    capabilities = TargetCapabilities(simulated_time=True, accounts=True, three_ds_completion=False, resettable=True)

    def __init__(self, name: str = "dry-run") -> None:
        self.name = name
        self.base_url = ""
        self._accounts = 0
        self._payments = 0

    async def reset(self, run_id: str, ruleset: dict[str, Any]) -> str:
        self._accounts = self._payments = 0
        return ruleset_hash(ruleset)

    async def create_account(self, req: AccountCreateRequest) -> AccountResponse:
        self._accounts += 1
        return AccountResponse(account_id=f"dry_acct_{self._accounts:06d}", created_at=req.timestamp)

    async def submit_payment(self, req: PaymentRequest) -> PaymentResponse:
        self._payments += 1
        return PaymentResponse(
            payment_id=f"dry_pay_{self._payments:06d}", status=PaymentStatus.ERROR, decision=None, reason_code="DRY_RUN"
        )

    async def complete_3ds(self, payment_id: str, result: ThreeDSResult) -> PaymentResponse:
        return PaymentResponse(payment_id=payment_id, status=PaymentStatus.ERROR, decision=None, reason_code="DRY_RUN")
