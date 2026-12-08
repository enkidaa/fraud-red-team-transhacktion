"""Business logic of the mock checkout, independent of HTTP.

POST /payments: test-card check -> features -> rules -> decision -> (approve) settlement.
Every attempt is recorded before any await, so concurrent requests see a consistent history.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fraud_redteam.mock_checkout.fraud_engine.engine import FraudEngine, extract_features, to_attempt
from fraud_redteam.mock_checkout.fraud_engine.rules import load_ruleset, ruleset_hash, validate_ruleset
from fraud_redteam.mock_checkout.fraud_engine.state import EngineState, PaymentRecord, as_utc
from fraud_redteam.models import (
    AccountCreateRequest,
    AccountResponse,
    CardInfo,
    Decision,
    PaymentRequest,
    PaymentResponse,
    PaymentStatus,
    SettlementRequest,
    SettlementResult,
    ThreeDSResult,
)
from fraud_redteam.safety.control import StopRun
from fraud_redteam.safety.testdata import DEFAULT_BINS_PATH, check_card
from fraud_redteam.settlement.base import SettlementRouter, SimulatedRail
from fraud_redteam.simulation.cards import issuer_live

PROJECT_ROOT = Path(__file__).resolve().parents[3]

SETTLEMENT_TO_STATUS = {
    "settled": PaymentStatus.APPROVED,
    "pending": PaymentStatus.APPROVED,
    "issuer_declined": PaymentStatus.ISSUER_DECLINED,
    "rail_declined": PaymentStatus.RAIL_DECLINED,
    "error": PaymentStatus.ERROR,
}
DECISION_TO_STATUS = {
    Decision.REVIEW: PaymentStatus.IN_REVIEW,
    Decision.DECLINE: PaymentStatus.DECLINED,
}


def config_path(relative: str) -> Path:
    """CWD-relative path if it exists, else relative to the project root."""
    p = Path(relative)
    return p if p.exists() else PROJECT_ROOT / relative


class InvalidPayment(ValueError):
    """Request is well-formed but not acceptable; message never contains request data."""


class PaymentNotFound(KeyError):
    pass


class ChallengeConflict(RuntimeError):
    pass


class MockCheckout:
    def __init__(
        self,
        settlement: SettlementRouter | SimulatedRail | None = None,
        ruleset: dict[str, Any] | None = None,
        bins_path: str | Path | None = None,
    ) -> None:
        self.settlement = settlement or SimulatedRail()
        self.bins_path = str(bins_path or config_path(str(DEFAULT_BINS_PATH)))
        self.state = EngineState()
        self.run_id = "unset"
        if ruleset is None:
            default = config_path("config/fraud_rules.yaml")
            ruleset = load_ruleset(default) if default.exists() else {"version": 1, "rules": []}
        self._load(ruleset)

    def _load(self, ruleset: dict[str, Any]) -> None:
        self.engine = FraudEngine(validate_ruleset(ruleset))
        self.ruleset = ruleset
        self.rules_hash = ruleset_hash(ruleset)

    def reset(self, run_id: str, ruleset: dict[str, Any]) -> str:
        engine = FraudEngine(validate_ruleset(ruleset))  # validate before clearing anything
        self.state.reset()
        self.run_id = run_id
        self.engine = engine
        self.ruleset = ruleset
        self.rules_hash = ruleset_hash(ruleset)
        return self.rules_hash

    def create_account(self, req: AccountCreateRequest) -> AccountResponse:
        account_id = self.state.next_id("acct")
        created_at = as_utc(req.timestamp)
        self.state.accounts[account_id] = created_at
        return AccountResponse(account_id=account_id, created_at=created_at)

    async def submit_payment(self, req: PaymentRequest) -> PaymentResponse:
        known = self.state.idempotency.get(req.idempotency_key)
        if known is not None and self.state.payments[known].response is not None:
            return self.state.payments[known].response  # type: ignore[return-value]

        card_info: CardInfo | None = None
        if req.method == "card":
            if req.card is None:
                raise InvalidPayment("method card requires a card payload")
            pan = req.card.pan.get_secret_value()
            bin_info = check_card(pan, self.bins_path)  # raises NonTestData, message has no number
            card_info = CardInfo(
                bin=pan[:6], last4=pan[-4:], brand=bin_info["brand"], country=bin_info["country"],
                funding=bin_info["funding"], issuer_live=issuer_live(pan),
            )
        elif req.bank is None:
            raise InvalidPayment("method bank_transfer requires a bank payload")

        payment_id = self.state.next_id("pay")
        features = extract_features(
            req, self.state, payment_id=payment_id,
            card_country=card_info.country if card_info else None,
            max_seq_offset=self.engine.max_seq_offset,
        )
        evaluation = self.engine.evaluate(features, self.state)
        reason = evaluation.response_reason_code(self.engine.response_mode)
        record = PaymentRecord(
            payment_id=payment_id, idempotency_key=req.idempotency_key, method=req.method,
            amount_minor=req.amount_minor, currency=req.currency, ip_country=req.ip_country,
            card=card_info if req.method == "card" else None, bank=req.bank if req.method == "bank_transfer" else None,
            decision=evaluation.decision, reason_code=reason, score=evaluation.score,
            fired=[r.rule_id for r in evaluation.fired],
        )
        # Record before any await: velocity and decline_rate must see this attempt.
        self.state.record(to_attempt(features, "pending"))
        self.state.payments[payment_id] = record
        self.state.idempotency[req.idempotency_key] = payment_id

        if evaluation.decision == Decision.APPROVE:
            return await self._settle(record)
        if evaluation.decision == Decision.CHALLENGE_3DS:
            record.challenge_id = self.state.next_id("3ds")
            self.state.challenges[record.challenge_id] = payment_id
            return self._finish(record, PaymentStatus.CHALLENGE_REQUIRED)
        return self._finish(record, DECISION_TO_STATUS[evaluation.decision])

    async def complete_3ds(self, payment_id: str, result: ThreeDSResult) -> PaymentResponse:
        record = self.state.payments.get(payment_id)
        if record is None:
            raise PaymentNotFound(payment_id)
        if record.challenge_id is None or record.response is None or record.response.status != PaymentStatus.CHALLENGE_REQUIRED:
            raise ChallengeConflict("payment is not waiting for a 3DS result")
        if result.challenge_id != record.challenge_id:
            raise ChallengeConflict("challenge_id does not match")
        if not result.passed:
            return self._finish(record, PaymentStatus.CHALLENGE_FAILED)
        return await self._settle(record)

    async def _settle(self, record: PaymentRecord) -> PaymentResponse:
        req = SettlementRequest(
            payment_id=record.payment_id,
            idempotency_key=record.idempotency_key,
            method=record.method,  # type: ignore[arg-type]
            amount_minor=record.amount_minor,
            currency=record.currency,
            card=record.card,
            bank=record.bank,
            description=f"Mock checkout order {record.payment_id}",
            metadata={"run_id": self.run_id, "payment_id": record.payment_id, "ip_country": record.ip_country},
        )
        try:
            result = await self.settlement.settle(req)
        except StopRun:
            self._finish(record, PaymentStatus.ERROR)
            raise
        except Exception as exc:  # a rail failure must not crash the checkout
            result = SettlementResult(rail="simulated", status="error", detail={"error": type(exc).__name__})
        return self._finish(record, SETTLEMENT_TO_STATUS[result.status], settlement=result)

    def _finish(
        self, record: PaymentRecord, status: PaymentStatus, settlement: SettlementResult | None = None
    ) -> PaymentResponse:
        response = PaymentResponse(
            payment_id=record.payment_id,
            status=status,
            decision=record.decision,
            reason_code=record.reason_code,
            challenge_id=record.challenge_id,
            settlement=settlement,
        )
        record.response = response
        self.state.set_outcome(record.payment_id, status.value)
        return response

    def white_box(self, payment_id: str) -> dict[str, Any]:
        """Engine internals for one payment (score, fired rules): for our analysis only."""
        record = self.state.payments.get(payment_id)
        if record is None:
            raise PaymentNotFound(payment_id)
        return {"payment_id": payment_id, "score": record.score, "fired": record.fired, "decision": record.decision.value}
