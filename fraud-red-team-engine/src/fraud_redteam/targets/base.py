"""TargetAdapter: how the red team talks to a system under test."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from pydantic import BaseModel

from fraud_redteam.models import (
    AccountCreateRequest,
    AccountResponse,
    PaymentRequest,
    PaymentResponse,
    ThreeDSResult,
)


class TargetCapabilities(BaseModel):
    simulated_time: bool = True  # target reasons on the request timestamp
    accounts: bool = True
    three_ds_completion: bool = True
    resettable: bool = True


class TargetAdapter(ABC):
    name: str
    base_url: str
    capabilities: TargetCapabilities = TargetCapabilities()

    @abstractmethod
    async def reset(self, run_id: str, ruleset: dict[str, Any]) -> str:
        """Clear target state and load the ruleset. Returns the hash of the loaded ruleset."""

    @abstractmethod
    async def create_account(self, req: AccountCreateRequest) -> AccountResponse: ...

    @abstractmethod
    async def submit_payment(self, req: PaymentRequest) -> PaymentResponse: ...

    @abstractmethod
    async def complete_3ds(self, payment_id: str, result: ThreeDSResult) -> PaymentResponse: ...

    async def aclose(self) -> None:
        return None
