"""Black-box rule inference, then compared with the real ruleset (white box).

Inference uses only what an attacker observes from outside: amount, attempt counts it can
reconstruct from its own history, engine decision and reason code. The thresholds are
boundaries between the largest value that still passed and the smallest value that
triggered a decision (a binary-search bracket); confidence grows with the number of samples
on each side, with a tight bracket and with consistent observations.

Only afterwards the ruleset (white box) is read to fill matched_rule_id, true_value and abs_error.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from fraud_redteam.analysis.common import (
    WindowIndex,
    card_key,
    is_engine_row,
    rule_decision,
    rule_window,
    rules_of,
)
from fraud_redteam.models import Condition, Decision, InferredRule, TransactionRecord

_H1 = timedelta(hours=1)


@dataclass
class _Bracket:
    lower: float | None  # largest value that did not trigger
    upper: float  # smallest value that triggered
    n_lower: int
    n_upper: int
    consistency: float  # share of non-triggering samples on the correct side of the boundary
    reason_code: str | None


def _select_by_reason(rows: list[TransactionRecord], keyword_sets: list[tuple[str, ...]]) -> tuple[list[TransactionRecord], str | None]:
    """Keep the rows whose reason code matches the most frequent code containing all keywords.

    With generic reason codes (nothing matches) every row is kept.
    """
    for keywords in keyword_sets:
        codes = Counter(
            r.reason_code for r in rows if r.reason_code and all(k in r.reason_code.upper() for k in keywords)
        )
        if codes:
            code = codes.most_common(1)[0][0]
            return [r for r in rows if r.reason_code == code], code
    return rows, None


def _bracket(
    passed: list[float], triggered: list[float], reason_code: str | None
) -> _Bracket | None:
    if not triggered:
        return None
    upper = min(triggered)
    below = [v for v in passed if v < upper]
    violations = sum(1 for v in passed if v >= upper)
    return _Bracket(
        lower=max(below) if below else None,
        upper=upper,
        n_lower=len(below),
        n_upper=len(triggered),
        consistency=1 - violations / len(passed) if passed else 1.0,
        reason_code=reason_code,
    )


def _confidence(b: _Bracket, tightness: float) -> float:
    support = min(b.n_lower, b.n_upper)
    support_factor = support / (support + 1)
    return round(max(0.0, min(1.0, support_factor * tightness * b.consistency)), 3)


# ---------------------------------------------------------------------------
# Matching with the real ruleset
# ---------------------------------------------------------------------------


def _match(
    candidates: list[dict[str, Any]],
    ruleset: dict[str, Any],
    reason_code: str | None,
    decision: Decision,
    field: str,
    estimate: float,
) -> tuple[str | None, Any, float | None]:
    if not candidates:
        return None, None, None
    rule = next((r for r in candidates if reason_code and r.get("reason_code") == reason_code), None)
    if rule is None:
        same_decision = [r for r in candidates if rule_decision(r, ruleset) == decision.value and not r.get("when")]
        pool = same_decision or candidates
        rule = min(pool, key=lambda r: abs(float(r.get(field, 0)) - estimate))
    true_value = rule.get(field)
    abs_error = abs(estimate - float(true_value)) if isinstance(true_value, (int, float)) else None
    return rule.get("id"), true_value, abs_error


# ---------------------------------------------------------------------------
# (a) / (b) amount thresholds
# ---------------------------------------------------------------------------


def _infer_amount(
    rows: list[TransactionRecord], ruleset: dict[str, Any], decision: Decision, passing: set[Decision]
) -> InferredRule | None:
    cards = [r for r in rows if r.method != "bank_transfer" and r.amount_minor and r.decision is not None]
    triggered, code = _select_by_reason([r for r in cards if r.decision == decision], [("AMOUNT",)])
    b = _bracket([r.amount_eur for r in cards if r.decision in passing], [r.amount_eur for r in triggered], code)
    if b is None:
        return None
    if b.lower is not None:
        estimate = round((b.lower + b.upper) / 2, 2)
        tightness = 1 - (b.upper - b.lower) / b.upper
    else:
        estimate, tightness = b.upper, 0.3
    candidates = [r for r in rules_of(ruleset) if r.get("type") == "amount_threshold" and "max_amount_eur" in r]
    rule_id, true_value, abs_error = _match(candidates, ruleset, code, decision, "max_amount_eur", estimate)
    return InferredRule(
        conditions=[Condition(dimension="amount_eur", operator=">", value=estimate)],
        decision=decision,
        confidence=_confidence(b, tightness),
        samples=b.n_lower + b.n_upper,
        matched_rule_id=rule_id,
        true_value=true_value,
        abs_error=abs_error,
    )


# ---------------------------------------------------------------------------
# (c) attempts per card per hour
# ---------------------------------------------------------------------------


def _infer_card_velocity(
    index: WindowIndex,
    rows: list[TransactionRecord],
    ruleset: dict[str, Any],
    decision: Decision,
    passing: set[Decision],
) -> InferredRule | None:
    cards = [r for r in rows if r.method != "bank_transfer" and card_key(r) and r.decision is not None]
    triggered, code = _select_by_reason(
        [r for r in cards if r.decision == decision], [("VELOCITY", "CARD"), ("VELOCITY",)]
    )
    # The boundary for each card is its FIRST triggering attempt.
    first_by_card: dict[str, TransactionRecord] = {}
    for r in sorted(triggered, key=lambda r: (r.sim_ts, r.seq)):
        first_by_card.setdefault(card_key(r) or "", r)
    if not first_by_card:
        return None
    passed = [float(index.count("card", r, _H1)) for r in cards if r.decision in passing]
    b = _bracket(passed, [float(index.count("card", r, _H1)) for r in first_by_card.values()], code)
    if b is None:
        return None
    upper_allowed = b.upper - 1  # rule fires when count > max_count
    if b.lower is not None:
        estimate = float(round((b.lower + upper_allowed) / 2))
        tightness = 1 / (1 + max(0.0, upper_allowed - b.lower))
    else:
        estimate, tightness = upper_allowed, 0.3
    b.n_upper = len(first_by_card)
    candidates = [
        r
        for r in rules_of(ruleset)
        if r.get("type") == "velocity" and r.get("entity") == "card" and "max_count" in r
        and rule_window(r) in (None, _H1)
    ]
    rule_id, true_value, abs_error = _match(candidates, ruleset, code, decision, "max_count", estimate)
    return InferredRule(
        conditions=[
            Condition(dimension="attempts_per_card", operator=">", value=int(estimate), entity="card", window="1h")
        ],
        decision=decision,
        confidence=_confidence(b, tightness),
        samples=b.n_lower + b.n_upper,
        matched_rule_id=rule_id,
        true_value=true_value,
        abs_error=abs_error,
    )


def infer_rules(records: list[TransactionRecord], ruleset: dict[str, Any]) -> list[InferredRule]:
    """Inferred rules: amount -> 3DS, amount -> decline, attempts per card per hour -> 3DS / decline."""
    ruleset = ruleset or {}
    rows = sorted((r for r in records if is_engine_row(r)), key=lambda r: (r.sim_ts, r.seq))
    index = WindowIndex(rows)
    candidates = [
        _infer_amount(rows, ruleset, Decision.CHALLENGE_3DS, {Decision.APPROVE}),
        _infer_amount(rows, ruleset, Decision.DECLINE, {Decision.APPROVE, Decision.CHALLENGE_3DS}),
        _infer_card_velocity(index, rows, ruleset, Decision.CHALLENGE_3DS, {Decision.APPROVE}),
        _infer_card_velocity(index, rows, ruleset, Decision.DECLINE, {Decision.APPROVE, Decision.CHALLENGE_3DS}),
    ]
    return [c for c in candidates if c is not None]
