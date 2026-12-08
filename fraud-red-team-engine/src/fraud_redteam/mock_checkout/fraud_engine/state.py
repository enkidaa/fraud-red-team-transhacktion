"""In-memory state of the mock checkout: attempt history per entity, accounts, payments.

No PAN is ever stored: cards are kept as keyed hashes, BIN and last 4 only.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime

from fraud_redteam.models import BankPayload, CardInfo, Decision, PaymentResponse


def as_utc(ts: datetime) -> datetime:
    """Naive timestamps are taken as UTC so comparisons never mix naive and aware values."""
    return ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)


@dataclass
class Attempt:
    payment_id: str
    ts: datetime
    amount_eur: float
    method: str
    entities: dict[str, str | None]
    seq_hash: str | None  # keyed hash of (BIN, PAN body), for sequential-card detection
    outcome: str  # PaymentStatus value; updated when the payment reaches its final state


@dataclass
class PaymentRecord:
    """What the checkout keeps to finish a payment later (3DS). No PAN."""

    payment_id: str
    idempotency_key: str
    method: str
    amount_minor: int
    currency: str
    ip_country: str
    card: CardInfo | None
    bank: BankPayload | None
    decision: Decision
    reason_code: str  # as returned to the client (detailed or generic)
    score: float
    fired: list[str] = field(default_factory=list)  # rule ids, white-box only
    challenge_id: str | None = None
    response: PaymentResponse | None = None


class EngineState:
    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self._key = secrets.token_bytes(32)  # per-run key: hashes are not comparable across runs
        self._by_entity: dict[tuple[str, str], list[Attempt]] = defaultdict(list)
        self.attempts: dict[str, Attempt] = {}
        self.accounts: dict[str, datetime] = {}  # account_id -> created_at
        self.payments: dict[str, PaymentRecord] = {}
        self.idempotency: dict[str, str] = {}  # idempotency_key -> payment_id
        self.challenges: dict[str, str] = {}  # challenge_id -> payment_id
        self._counters: dict[str, int] = defaultdict(int)

    def next_id(self, prefix: str) -> str:
        self._counters[prefix] += 1
        return f"{prefix}_{self._counters[prefix]:06d}"

    def digest(self, kind: str, value: str) -> str:
        return hmac.new(self._key, f"{kind}:{value}".encode(), hashlib.sha256).hexdigest()[:32]

    def record(self, attempt: Attempt) -> None:
        self.attempts[attempt.payment_id] = attempt
        for kind, value in attempt.entities.items():
            if value is not None:
                self._by_entity[(kind, value)].append(attempt)

    def set_outcome(self, payment_id: str, outcome: str) -> None:
        attempt = self.attempts.get(payment_id)
        if attempt is not None:
            attempt.outcome = outcome

    def in_window(self, kind: str, value: str, start_exclusive: datetime, end_inclusive: datetime) -> list[Attempt]:
        """Recorded attempts of one entity with start < ts <= end (event time)."""
        return [a for a in self._by_entity.get((kind, value), ()) if start_exclusive < a.ts <= end_inclusive]
