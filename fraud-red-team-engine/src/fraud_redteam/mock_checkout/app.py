"""Mock checkout (FastAPI): the system under test.

Serve over real HTTP with:
    uv run uvicorn --factory fraud_redteam.mock_checkout.app:create_app --host 127.0.0.1 --port 8000

Validation errors never echo the request input: payment bodies carry card numbers.
"""

# No `from __future__ import annotations`: FastAPI must resolve endpoint annotations at runtime.

from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ValidationError

from fraud_redteam.mock_checkout.service import ChallengeConflict, InvalidPayment, MockCheckout, PaymentNotFound
from fraud_redteam.models import (
    AccountCreateRequest,
    AccountResponse,
    PaymentRequest,
    PaymentResponse,
    ThreeDSResult,
)
from fraud_redteam.safety.audit import redact
from fraud_redteam.safety.testdata import NonTestData
from fraud_redteam.settlement.base import SettlementRouter


class ResetRequest(BaseModel):
    run_id: str
    ruleset: dict[str, Any]


class ResetResponse(BaseModel):
    rules_hash: str


def _safe_errors(errors: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep only location, type and message of each error; never the input or its context."""
    safe = []
    for e in errors:
        loc = [p if isinstance(p, int) else str(p) for p in e.get("loc", ())]
        safe.append(redact({"loc": loc, "type": str(e.get("type", "")), "msg": str(e.get("msg", ""))}))
    return safe


def create_app(
    settlement: SettlementRouter | None = None,
    *,
    ruleset: dict[str, Any] | None = None,
    bins_path: str | Path | None = None,
) -> FastAPI:
    """ruleset: initial rules (default config/fraud_rules.yaml); POST /admin/reset replaces them."""
    checkout = MockCheckout(settlement=settlement, ruleset=ruleset, bins_path=bins_path)
    app = FastAPI(title="Mock checkout - system under test", version="0.1.0")
    app.state.checkout = checkout

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={"error": "invalid_request", "detail": _safe_errors(list(exc.errors()))},
        )

    @app.exception_handler(NonTestData)
    async def _non_test_data(_: Request, __: NonTestData) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={"error": "non_test_data", "detail": "card rejected: not a project test card (number not logged)"},
        )

    @app.exception_handler(InvalidPayment)
    async def _invalid_payment(_: Request, exc: InvalidPayment) -> JSONResponse:
        return JSONResponse(status_code=422, content={"error": "invalid_request", "detail": str(exc)})

    @app.exception_handler(PaymentNotFound)
    async def _not_found(_: Request, __: PaymentNotFound) -> JSONResponse:
        return JSONResponse(status_code=404, content={"error": "not_found", "detail": "unknown payment"})

    @app.exception_handler(ChallengeConflict)
    async def _conflict(_: Request, exc: ChallengeConflict) -> JSONResponse:
        return JSONResponse(status_code=409, content={"error": "conflict", "detail": str(exc)})

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "run_id": checkout.run_id, "rules_hash": checkout.rules_hash}

    @app.post("/admin/reset", response_model=ResetResponse)
    async def admin_reset(body: ResetRequest) -> Any:
        try:
            rules_hash = checkout.reset(body.run_id, body.ruleset)
        except ValidationError as exc:
            return JSONResponse(
                status_code=422,
                content={"error": "invalid_ruleset", "detail": _safe_errors(exc.errors(include_input=False))},
            )
        return ResetResponse(rules_hash=rules_hash)

    @app.get("/admin/ruleset")
    async def admin_ruleset() -> dict[str, Any]:
        return {"run_id": checkout.run_id, "rules_hash": checkout.rules_hash, "ruleset": checkout.ruleset}

    @app.get("/admin/payments/{payment_id}")
    async def admin_payment(payment_id: str) -> dict[str, Any]:
        return checkout.white_box(payment_id)

    @app.post("/accounts", response_model=AccountResponse)
    async def create_account(req: AccountCreateRequest) -> AccountResponse:
        return checkout.create_account(req)

    @app.post("/payments", response_model=PaymentResponse)
    async def submit_payment(req: PaymentRequest) -> PaymentResponse:
        return await checkout.submit_payment(req)

    @app.post("/payments/{payment_id}/3ds", response_model=PaymentResponse)
    async def complete_3ds(payment_id: str, result: ThreeDSResult) -> PaymentResponse:
        return await checkout.complete_3ds(payment_id, result)

    return app
