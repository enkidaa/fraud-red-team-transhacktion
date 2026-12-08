"""Helpers shared by metrics, findings and inference."""

from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
from collections.abc import Callable, Iterable
from datetime import timedelta
from typing import Any

from fraud_redteam.models import (
    BLOCKED_BY_ENGINE,
    EXCLUDED_FROM_METRICS,
    FinalStatus,
    TransactionRecord,
    parse_duration,
)

SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def is_metric_row(r: TransactionRecord) -> bool:
    """Payment rows that enter the engine metrics (not warm-up, not error / dry run)."""
    return r.action_kind == "pay" and not r.is_warmup and r.final_status not in EXCLUDED_FROM_METRICS


def is_engine_row(r: TransactionRecord) -> bool:
    """Payment rows the engine actually saw (warm-up included): used for window counts."""
    return r.action_kind == "pay" and r.final_status not in EXCLUDED_FROM_METRICS


def metric_rows(records: Iterable[TransactionRecord]) -> list[TransactionRecord]:
    return sorted((r for r in records if is_metric_row(r)), key=lambda r: (r.sim_ts, r.seq))


def is_blocked(r: TransactionRecord) -> bool:
    return r.final_status in BLOCKED_BY_ENGINE


def is_approved(r: TransactionRecord) -> bool:
    return r.final_status == FinalStatus.APPROVED


def row_ref(r: TransactionRecord) -> str:
    """Evidence id of a row: the target payment id, else run:seq."""
    return r.payment_id or f"{r.run_id}:{r.seq}"


def ratio(num: int, den: int) -> float | None:
    return num / den if den else None


def card_key(r: TransactionRecord) -> str | None:
    if r.card_fingerprint:
        return r.card_fingerprint
    if r.card_bin and r.card_last4:
        return f"{r.card_bin}*{r.card_last4}"
    return None


ENTITY_KEYS: dict[str, Callable[[TransactionRecord], str | None]] = {
    "card": card_key,
    "device": lambda r: r.device_ref,
    "ip": lambda r: r.ip,
    "account": lambda r: r.account_ref,
    "bank": lambda r: r.bank_account_ref,
}


class WindowIndex:
    """Counts attempts per entity in the window (t - window, t], current attempt included.

    Same semantics as the fraud engine velocity rules (ARCHITETTURA.md section 13).
    """

    def __init__(self, records: Iterable[TransactionRecord]) -> None:
        rows = sorted((r for r in records if is_engine_row(r)), key=lambda r: (r.sim_ts, r.seq))
        self._times: dict[tuple[str, str], list[float]] = defaultdict(list)
        self._cards: dict[str, list[tuple[float, str]]] = defaultdict(list)
        for r in rows:
            ts = r.sim_ts.timestamp()
            for entity, key_fn in ENTITY_KEYS.items():
                key = key_fn(r)
                if key:
                    self._times[(entity, key)].append(ts)
            card = card_key(r)
            if r.device_ref and card:
                self._cards[r.device_ref].append((ts, card))

    def count(self, entity: str, r: TransactionRecord, window: timedelta) -> int:
        key = ENTITY_KEYS[entity](r)
        if not key:
            return 0
        times = self._times.get((entity, key), [])
        t = r.sim_ts.timestamp()
        hi = bisect_right(times, t)
        lo = bisect_right(times, t - window.total_seconds())
        return hi - lo

    def distinct_cards_on_device(self, r: TransactionRecord, window: timedelta) -> int:
        if not r.device_ref:
            return 0
        t = r.sim_ts.timestamp()
        start = t - window.total_seconds()
        return len({c for ts, c in self._cards.get(r.device_ref, []) if start < ts <= t})


# ---------------------------------------------------------------------------
# Ruleset access (the real configuration, white-box side)
# ---------------------------------------------------------------------------


def rules_of(ruleset: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not ruleset:
        return []
    rules = ruleset.get("rules", [])
    return [r for r in rules if isinstance(r, dict)]


def thresholds_of(ruleset: dict[str, Any] | None) -> dict[str, float]:
    defaults = {"challenge_3ds": 30.0, "review": 60.0, "decline": 80.0}
    if ruleset and isinstance(ruleset.get("thresholds"), dict):
        defaults.update({k: float(v) for k, v in ruleset["thresholds"].items()})
    return defaults


def rule_window(rule: dict[str, Any]) -> timedelta | None:
    window = rule.get("window")
    if window is None:
        return None
    try:
        return parse_duration(window)
    except (ValueError, TypeError):
        return None


def rule_decision(rule: dict[str, Any], ruleset: dict[str, Any] | None) -> str:
    """Decision a rule produces when it fires alone: score vs thresholds (or explicit action)."""
    if rule.get("action") == "decline":
        return "decline"
    score = float(rule.get("score", 0))
    th = thresholds_of(ruleset)
    if score >= th["decline"]:
        return "decline"
    if score >= th["review"]:
        return "review"
    if score >= th["challenge_3ds"]:
        return "challenge_3ds"
    return "approve"


def fmt_eur(minor: int | float | None) -> str:
    if minor is None:
        return "n/a"
    return f"{minor / 100:,.2f}"
