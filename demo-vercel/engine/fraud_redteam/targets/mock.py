"""Adapter for the mock checkout (in process via ASGITransport, or over HTTP on 127.0.0.1).

The httpx client is injected: it is built by fraud_redteam.safety.build_client and already
carries the base_url and the allowlist transport. This module never creates a client.
"""

from __future__ import annotations

from typing import Any

import httpx

from fraud_redteam.models import (
    AccountCreateRequest,
    AccountResponse,
    PaymentRequest,
    PaymentResponse,
    PaymentStatus,
    ThreeDSResult,
)
from fraud_redteam.targets.base import TargetAdapter, TargetCapabilities


class TargetHTTPError(RuntimeError):
    """Non-2xx answer from the target. Carries only the status code and the error kind, never the body."""

    def __init__(self, operation: str, status_code: int, error: str = "") -> None:
        super().__init__(f"{operation}: target answered HTTP {status_code} {error}".strip())
        self.status_code = status_code


def _error_kind(resp: httpx.Response) -> str:
    try:
        body = resp.json()
    except ValueError:
        return ""
    return str(body.get("error", "")) if isinstance(body, dict) else ""


class MockCheckoutAdapter(TargetAdapter):
    capabilities = TargetCapabilities(simulated_time=True, accounts=True, three_ds_completion=True, resettable=True)

    def __init__(self, client: httpx.AsyncClient, name: str = "mock-local") -> None:
        self.client = client
        self.name = name
        self.base_url = str(client.base_url)

    async def _post(self, operation: str, path: str, body: dict[str, Any]) -> httpx.Response:
        resp = await self.client.post(path, json=body)
        if resp.status_code >= 400:
            raise TargetHTTPError(operation, resp.status_code, _error_kind(resp))
        return resp

    async def reset(self, run_id: str, ruleset: dict[str, Any]) -> str:
        resp = await self._post("reset", "/admin/reset", {"run_id": run_id, "ruleset": ruleset})
        return str(resp.json()["rules_hash"])

    async def create_account(self, req: AccountCreateRequest) -> AccountResponse:
        resp = await self._post("create_account", "/accounts", req.model_dump(mode="json"))
        return AccountResponse.model_validate(resp.json())

    async def submit_payment(self, req: PaymentRequest) -> PaymentResponse:
        resp = await self.client.post("/payments", json=req.wire_json())
        if resp.status_code == 422:
            # Rejected input (e.g. non-test card): an outcome for this attempt, not a crash of the run.
            return PaymentResponse(
                payment_id="", status=PaymentStatus.ERROR, decision=None,
                reason_code=f"HTTP_422_{_error_kind(resp).upper() or 'INVALID'}",
            )
        if resp.status_code >= 400:
            raise TargetHTTPError("submit_payment", resp.status_code, _error_kind(resp))
        return PaymentResponse.model_validate(resp.json())

    async def complete_3ds(self, payment_id: str, result: ThreeDSResult) -> PaymentResponse:
        resp = await self._post("complete_3ds", f"/payments/{payment_id}/3ds", result.model_dump(mode="json"))
        return PaymentResponse.model_validate(resp.json())

    async def aclose(self) -> None:
        await self.client.aclose()
