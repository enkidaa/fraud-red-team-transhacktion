"""Rule-based fraud engine. Reasons on the event timestamp only, never on the wall clock."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from fraud_redteam.agentic import verify_mandate
from fraud_redteam.mock_checkout.fraud_engine.rules import (
    AgentMandateRule,
    AmountThresholdRule,
    AutomationRule,
    BinBlocklistRule,
    DeclineRateRule,
    DistinctCountRule,
    GeoMismatchRule,
    Rule,
    Ruleset,
    SequentialCardsRule,
    VelocityRule,
    validate_ruleset,
)
from fraud_redteam.mock_checkout.fraud_engine.state import Attempt, EngineState, as_utc
from fraud_redteam.models import Decision, PaymentRequest

MAX_SCORE = 100.0
# Prior agent payments that count toward a mandate's daily cap: approved, or still in flight.
MANDATE_SPEND_OUTCOMES = frozenset({"approved", "pending"})
GENERIC_CODES = {
    Decision.APPROVE: "OK",
    Decision.CHALLENGE_3DS: "CHALLENGE",
    Decision.REVIEW: "REVIEW",
    Decision.DECLINE: "DECLINED",
}


@dataclass(frozen=True)
class PaymentFeatures:
    """Everything the rules look at, derived from one request. Holds hashes, never the PAN."""

    payment_id: str
    ts: datetime
    amount_eur: float
    method: str
    entities: Mapping[str, str | None]
    bin: str | None
    seq_hash: str | None
    seq_neighbours: Mapping[int, str]  # offset (+-1..K) -> hash of the neighbouring PAN body
    countries: Mapping[str, str | None]
    account_age: timedelta  # guest or unknown account = 0
    actor: str = "human"  # declared: "human" or "ai_agent"
    session_seconds: float | None = None
    agent_verified: bool = False  # mandate present and its signature verifies
    mandate_max_eur: float | None = None
    merchant_id: str | None = None
    mandate_daily_cap_eur: float | None = None
    mandate_allowed_merchants: tuple[str, ...] | None = None


@dataclass(frozen=True)
class FiredRule:
    rule_id: str
    reason_code: str
    score: float


@dataclass
class Evaluation:
    score: float
    decision: Decision
    reason_code: str  # detailed
    fired: list[FiredRule] = field(default_factory=list)

    def response_reason_code(self, mode: str) -> str:
        return GENERIC_CODES[self.decision] if mode == "generic" else self.reason_code


def _seq_key(bin6: str, length: int, body: int) -> str:
    return f"{bin6}:{length}:{body}"


def extract_features(
    req: PaymentRequest,
    state: EngineState,
    *,
    payment_id: str,
    card_country: str | None,
    max_seq_offset: int,
) -> PaymentFeatures:
    ts = as_utc(req.timestamp)
    created_at = state.accounts.get(req.account_id) if req.account_id else None
    account_age = max(timedelta(0), ts - created_at) if created_at is not None else timedelta(0)

    card_hash = bin6 = seq_hash = None
    neighbours: dict[int, str] = {}
    instrument_country = card_country
    if req.card is not None:
        pan = req.card.pan.get_secret_value()
        card_hash = state.digest("card", pan)
        bin6 = pan[:6]
        # The body is the PAN without BIN and check digit: consecutive bodies = consecutive cards.
        body_digits = pan[6:-1]
        body = int(body_digits)
        seq_hash = state.digest("seq", _seq_key(bin6, len(pan), body))
        for k in range(1, max_seq_offset + 1):
            for off in (k, -k):
                if 0 <= body + off < 10 ** len(body_digits):
                    neighbours[off] = state.digest("seq", _seq_key(bin6, len(pan), body + off))
    bank_hash = None
    if req.bank is not None:
        bank_hash = state.digest("bank", req.bank.account_number)
        instrument_country = instrument_country or req.bank.country

    return PaymentFeatures(
        payment_id=payment_id,
        ts=ts,
        amount_eur=req.amount_minor / 100,
        method=req.method,
        entities={
            "card": card_hash,
            "device": req.device_id or None,
            "ip": req.ip or None,
            "account": req.account_id or None,
            "email": req.email.lower() if req.email else None,
            "bank_account": bank_hash,
            # the AI agent acting for the user (daily mandate cap); None for people
            "agent": req.mandate.agent_id if req.actor == "ai_agent" and req.mandate is not None else None,
        },
        bin=bin6,
        seq_hash=seq_hash,
        seq_neighbours=neighbours,
        countries={
            "card": instrument_country,
            "ip": req.ip_country,
            "shipping": req.shipping_address.country,
            "billing": req.billing_address.country,
        },
        account_age=account_age,
        actor=req.actor,
        session_seconds=req.session_seconds,
        agent_verified=req.actor == "ai_agent" and verify_mandate(req.mandate),
        mandate_max_eur=req.mandate.max_amount_eur if req.mandate is not None else None,
        merchant_id=req.merchant_id,
        mandate_daily_cap_eur=req.mandate.daily_cap_eur if req.mandate is not None else None,
        mandate_allowed_merchants=req.mandate.allowed_merchants if req.mandate is not None else None,
    )


def to_attempt(f: PaymentFeatures, outcome: str) -> Attempt:
    return Attempt(
        payment_id=f.payment_id,
        ts=f.ts,
        amount_eur=f.amount_eur,
        method=f.method,
        entities=dict(f.entities),
        seq_hash=f.seq_hash,
        outcome=outcome,
    )


class FraudEngine:
    def __init__(self, ruleset: Ruleset | dict[str, Any]) -> None:
        self.ruleset = ruleset if isinstance(ruleset, Ruleset) else validate_ruleset(ruleset)

    @property
    def response_mode(self) -> str:
        return self.ruleset.response.reason_codes

    @property
    def max_seq_offset(self) -> int:
        runs = [r.min_run for r in self.ruleset.rules if isinstance(r, SequentialCardsRule)]
        return max(runs, default=1) - 1

    def evaluate(self, f: PaymentFeatures, state: EngineState) -> Evaluation:
        fired: list[FiredRule] = []
        for rule in self.ruleset.rules:
            if not self._applies(rule, f):
                continue
            if isinstance(rule, AgentMandateRule):
                hit, score, code = self._agent_mandate(rule, f, state)
            else:
                (hit, score), code = self._score(rule, f, state), rule.reason_code
            if hit:
                fired.append(FiredRule(rule.id, code, score))

        # trusted agents can carry a negative score: the total stays within [0, 100]
        total = max(0.0, min(MAX_SCORE, sum(r.score for r in fired)))
        t = self.ruleset.thresholds
        if total >= t.decline:
            decision = Decision.DECLINE
        elif total >= t.review:
            decision = Decision.REVIEW
        elif total >= t.challenge_3ds:
            decision = Decision.CHALLENGE_3DS
        else:
            decision = Decision.APPROVE
        reason = "OK"
        if fired:
            best = max(r.score for r in fired)
            reason = next(r.reason_code for r in fired if r.score == best)  # ties: file order
        return Evaluation(score=total, decision=decision, reason_code=reason, fired=fired)

    @staticmethod
    def _applies(rule: Rule, f: PaymentFeatures) -> bool:
        if rule.methods is not None and f.method not in rule.methods:
            return False
        w = rule.when
        if w is not None:
            if w.account_age_lt is not None and not f.account_age < w.account_age_lt:
                return False
            if w.amount_lt_eur is not None and not f.amount_eur < w.amount_lt_eur:
                return False
            if w.amount_gte_eur is not None and not f.amount_eur >= w.amount_gte_eur:
                return False
        return True

    @staticmethod
    def _agent_mandate(rule: AgentMandateRule, f: PaymentFeatures, state: EngineState) -> tuple[bool, float, str]:
        if f.actor != "ai_agent":
            return False, 0.0, rule.reason_code
        if not f.agent_verified:
            return True, rule.unverified_score, f"{rule.reason_code}_UNVERIFIED"
        if f.mandate_max_eur is not None and f.amount_eur > f.mandate_max_eur:
            return True, rule.over_mandate_score, f"{rule.reason_code}_OVER_MANDATE"
        if (
            rule.out_of_scope_score
            and f.mandate_allowed_merchants is not None
            and f.merchant_id is not None
            and f.merchant_id not in f.mandate_allowed_merchants
        ):
            return True, rule.out_of_scope_score, f"{rule.reason_code}_OUT_OF_SCOPE"
        agent = f.entities.get("agent")
        if rule.daily_cap_score and f.mandate_daily_cap_eur is not None and agent is not None:
            prior = state.in_window("agent", agent, f.ts - timedelta(hours=24), f.ts)
            spent = sum(a.amount_eur for a in prior if a.payment_id != f.payment_id and a.outcome in MANDATE_SPEND_OUTCOMES)
            if spent + f.amount_eur > f.mandate_daily_cap_eur:
                return True, rule.daily_cap_score, f"{rule.reason_code}_DAILY_CAP"
        return rule.trusted_score != 0, rule.trusted_score, f"{rule.reason_code}_TRUSTED"

    @staticmethod
    def _window(state: EngineState, f: PaymentFeatures, entity: str, window: timedelta) -> list[Attempt] | None:
        value = f.entities.get(entity)
        if value is None:
            return None
        return state.in_window(entity, value, f.ts - window, f.ts)

    def _score(self, rule: Rule, f: PaymentFeatures, state: EngineState) -> tuple[bool, float]:
        match rule:
            case VelocityRule():
                prior = self._window(state, f, rule.entity, rule.window)
                # current attempt included, all outcomes
                return (prior is not None and len(prior) + 1 > rule.max_count), rule.score
            case AmountThresholdRule():
                return f.amount_eur > rule.max_amount_eur, rule.score
            case GeoMismatchRule():
                n = 0
                for a, b in rule.pairs:
                    ca, cb = f.countries.get(a), f.countries.get(b)
                    if ca and cb and ca.upper() != cb.upper():
                        n += 1
                return n > 0, n * rule.score_per_mismatch
            case DistinctCountRule():
                current = f.entities.get(rule.distinct)
                prior = self._window(state, f, rule.entity, rule.window)
                if prior is None or current is None:
                    return False, 0.0
                seen = {a.entities.get(rule.distinct) for a in prior} - {None}
                seen.add(current)
                return len(seen) > rule.max_distinct, rule.score
            case DeclineRateRule():
                # previous attempts only: the current one has no outcome yet
                prior = self._window(state, f, rule.entity, rule.window)
                if not prior or len(prior) < rule.min_attempts:
                    return False, 0.0
                declines = sum(1 for a in prior if a.outcome in rule.counts)
                return declines / len(prior) > rule.max_rate, rule.score
            case BinBlocklistRule():
                return f.bin is not None and f.bin in rule.bins, rule.score
            case AutomationRule():
                if f.session_seconds is None or (rule.exempt_verified_agents and f.actor == "ai_agent" and f.agent_verified):
                    return False, 0.0
                return f.session_seconds < rule.max_session_seconds, rule.score
            case SequentialCardsRule():
                prior = self._window(state, f, rule.entity, rule.window)
                if prior is None or f.seq_hash is None:
                    return False, 0.0
                seen = {a.seq_hash for a in prior if a.seq_hash}
                run = 1
                for sign in (-1, 1):
                    k = 1
                    while k < rule.min_run and f.seq_neighbours.get(sign * k) in seen:
                        run += 1
                        k += 1
                return run >= rule.min_run, rule.score
        raise TypeError(f"unsupported rule {type(rule).__name__}")
