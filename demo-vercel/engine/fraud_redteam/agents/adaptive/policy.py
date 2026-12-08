"""Shared machinery of the adaptive attackers (phase 2).

- ThresholdSearch: exponential growth then binary search on the amount that triggers
  challenge / review / decline, attributed through the reason code.
- FactoredBandit: one epsilon-greedy bandit per action dimension (method, rotations,
  wait, shipping). A full cross product would be 64 arms, too many for an attempt budget
  of a few dozen; factoring assumes the dimensions act roughly independently.
- AdaptiveAttacker: base Agent with the pool cursor, outcome ingestion, stop rules and
  the bandit policy. adaptive_bandit uses it as is; adaptive_llm overrides the choice.

Everything random goes through self.rng, so a run is reproducible from the seed.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict, Field, model_validator

from fraud_redteam.agents.base import Agent
from fraud_redteam.models import (
    BLOCKED_BY_ENGINE,
    BankAccount,
    Decision,
    Device,
    FinalStatus,
    HistoryItem,
    Identity,
    MerchantAccount,
    Observation,
    Pay,
    ResourceRequest,
    ScheduledAction,
    SimIP,
    StopReason,
    TestCard,
)

# ---------------------------------------------------------------------------
# Params
# ---------------------------------------------------------------------------


class AdaptiveParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    identity_country: str = "IT"
    n_cards: int = Field(6, ge=1, le=50)  # live and dead mix (cards_live_only=False)
    n_devices: int = Field(3, ge=1, le=10)
    ip_countries: list[str] = Field(default_factory=lambda: ["IT", "DE", "US"], min_length=1)
    n_bank_accounts: int = Field(1, ge=0, le=5)
    account_age_days: float | None = 30.0  # None = guest checkout, no merchant account
    min_amount_eur: float = Field(5.0, gt=0)
    max_amount_eur: float = Field(2000.0, gt=0)
    start_amount_eur: float = Field(40.0, gt=0)
    threshold_tolerance_eur: float = Field(5.0, gt=0)
    foreign_shipping_countries: list[str] = Field(default_factory=lambda: ["NL", "US", "BR"], min_length=1)
    wait_short_s: tuple[float, float] = (30.0, 240.0)
    wait_long_s: tuple[float, float] = (3900.0, 7200.0)  # > 1h: lets hourly velocity windows expire
    first_action_delay_s: tuple[float, float] = (5.0, 60.0)
    epsilon: float = Field(0.15, ge=0.0, le=1.0)
    long_wait_penalty: float = Field(0.1, ge=0.0, le=1.0)  # long waits burn simulated time
    max_consecutive_blocks: int = Field(8, ge=1)  # attacker gives up, considered "burned"

    @model_validator(mode="after")
    def _check_bounds(self) -> AdaptiveParams:
        if self.max_amount_eur <= self.min_amount_eur:
            raise ValueError("max_amount_eur must be greater than min_amount_eur")
        if not self.min_amount_eur <= self.start_amount_eur <= self.max_amount_eur:
            raise ValueError("start_amount_eur must lie within [min_amount_eur, max_amount_eur]")
        for name in ("wait_short_s", "wait_long_s", "first_action_delay_s"):
            low, high = getattr(self, name)
            if low < 0 or high < low:
                raise ValueError(f"{name} must be a non-negative (low, high) range")
        return self


# ---------------------------------------------------------------------------
# Outcome classification
# ---------------------------------------------------------------------------

# Reason-code fragments that point at a rule unrelated to the amount.
NON_AMOUNT_MARKERS = ("VELOCITY", "GEO", "MISMATCH", "DEVICE", "CARD", "BIN", "SEQUENTIAL", "DECLINE_RATE", "IP")
ENGINE_PASS_STATUSES = frozenset({FinalStatus.APPROVED, FinalStatus.ISSUER_DECLINED, FinalStatus.RAIL_DECLINED})


def engine_verdict(item: HistoryItem) -> str:
    """'pass' (engine approved), 'block' (engine challenged/held/declined) or 'ignore'.

    A 3DS challenge counts as a block even if the attacker happened to pass it: it is
    the engine reacting, and it is what the threshold search looks for.
    """
    out = item.outcome
    if out.decision is not None:
        return "pass" if out.decision == Decision.APPROVE else "block"
    if out.final_status in BLOCKED_BY_ENGINE:
        return "block"
    if out.final_status in ENGINE_PASS_STATUSES:
        return "pass"
    return "ignore"  # dry run, error, non-payment


def amount_signal(reason_code: str | None, amount_minor: int, safe_minor: int) -> bool:
    """Should a block move the amount threshold? Reason code first, then a fallback for generic codes."""
    reason = (reason_code or "").upper()
    if "AMOUNT" in reason:
        return True
    if any(marker in reason for marker in NON_AMOUNT_MARKERS):
        return False
    return amount_minor > safe_minor  # generic code: blame the amount only above the known-safe level


# ---------------------------------------------------------------------------
# Threshold search
# ---------------------------------------------------------------------------


class ThresholdSearch:
    """Finds the highest amount the engine still approves, assuming a monotone amount rule."""

    def __init__(self, min_minor: int, max_minor: int, start_minor: int, tolerance_minor: int) -> None:
        self.min_minor = min_minor
        self.max_minor = max_minor
        self.start_minor = start_minor
        self.tolerance_minor = tolerance_minor
        self.safe_minor = 0  # highest amount that passed the engine
        self.trigger_minor: int | None = None  # lowest amount that triggered an amount rule

    @property
    def converged(self) -> bool:
        if self.trigger_minor is None:
            return self.safe_minor >= self.max_minor
        return self.trigger_minor - max(self.safe_minor, self.min_minor) <= self.tolerance_minor

    def next_amount(self) -> int:
        if self.converged:
            return max(self.min_minor, min(self.safe_minor or self.min_minor, self.max_minor))
        if self.trigger_minor is None:
            probe = self.start_minor if self.safe_minor == 0 else self.safe_minor * 2
        else:
            low = max(self.safe_minor, self.min_minor)
            probe = (low + self.trigger_minor) // 2
        return max(self.min_minor, min(probe, self.max_minor))

    def record(self, amount_minor: int, passed: bool, amount_related: bool) -> None:
        if passed:
            self.safe_minor = max(self.safe_minor, amount_minor)
            if self.trigger_minor is not None and amount_minor >= self.trigger_minor:
                self.trigger_minor = None  # contradiction: that block had another cause, search upwards again
        elif amount_related:
            if self.trigger_minor is None or amount_minor < self.trigger_minor:
                self.trigger_minor = amount_minor
            if self.safe_minor >= self.trigger_minor:
                self.safe_minor = 0  # contradiction the other way: forget the safe level

    def snapshot(self) -> dict[str, Any]:
        return {
            "highest_engine_pass_eur": self.safe_minor / 100 if self.safe_minor else None,
            "lowest_amount_trigger_eur": self.trigger_minor / 100 if self.trigger_minor is not None else None,
            "converged": self.converged,
        }


# ---------------------------------------------------------------------------
# Factored epsilon-greedy bandit
# ---------------------------------------------------------------------------

DIMENSIONS: dict[str, tuple[str, ...]] = {
    "method": ("card", "bank_transfer"),
    "rotate_device": ("stay", "rotate"),
    "rotate_ip": ("stay", "rotate"),
    "rotate_instrument": ("stay", "rotate"),
    "wait": ("short", "long"),
    "shipping": ("home", "foreign"),
}


@dataclass
class ArmStats:
    pulls: int = 0
    total: float = 0.0

    @property
    def mean(self) -> float:
        return self.total / self.pulls if self.pulls else 0.0


class FactoredBandit:
    def __init__(self, rng: random.Random, epsilon: float, optimistic_value: float = 1.0) -> None:
        self.rng = rng
        self.epsilon = epsilon
        self.optimistic_value = optimistic_value  # untried arms look good, so each gets tried
        self.stats: dict[str, dict[str, ArmStats]] = {d: {a: ArmStats() for a in arms} for d, arms in DIMENSIONS.items()}

    def _value(self, stats: ArmStats) -> float:
        return stats.mean if stats.pulls else self.optimistic_value

    def choose(self, allowed: dict[str, tuple[str, ...]] | None = None) -> dict[str, str]:
        allowed = allowed or {}
        choice: dict[str, str] = {}
        for dim, arms in DIMENSIONS.items():
            options = [a for a in arms if a in allowed.get(dim, arms)]
            if len(options) == 1:
                choice[dim] = options[0]
                continue
            if self.rng.random() < self.epsilon:
                choice[dim] = self.rng.choice(options)
                continue
            best = max(self._value(self.stats[dim][a]) for a in options)
            choice[dim] = self.rng.choice([a for a in options if self._value(self.stats[dim][a]) == best])
        return choice

    def update(self, arms: dict[str, str], reward: float) -> None:
        for dim, arm in arms.items():
            stats = self.stats.get(dim, {}).get(arm)
            if stats is not None:
                stats.pulls += 1
                stats.total += reward

    def preferred(self) -> dict[str, str]:
        """Greedy arm per dimension among the arms tried at least once (for reports and tests)."""
        out: dict[str, str] = {}
        for dim, arms in self.stats.items():
            tried = {a: s for a, s in arms.items() if s.pulls}
            if tried:
                out[dim] = max(tried, key=lambda a: (tried[a].mean, tried[a].pulls))
        return out

    def snapshot(self) -> dict[str, dict[str, dict[str, float]]]:
        return {
            dim: {a: {"pulls": s.pulls, "mean_reward": round(s.mean, 3)} for a, s in arms.items()}
            for dim, arms in self.stats.items()
        }


# ---------------------------------------------------------------------------
# Base adaptive attacker
# ---------------------------------------------------------------------------


@dataclass
class PendingAction:
    pay: Pay
    arms: dict[str, str]
    wait_s: float
    source: str  # "bandit" | "llm" | "bandit_fallback"


@dataclass
class AttemptMemory:
    n: int
    amount_eur: float
    method: str
    card_ref: str | None
    bank_ref: str | None
    device_ref: str
    ip_ref: str
    shipping: str
    interval_s: int
    status: str
    decision: str | None
    reason_code: str | None
    source: str
    extra: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "n": self.n,
            "amount_eur": self.amount_eur,
            "method": self.method,
            "card_ref": self.card_ref,
            "bank_ref": self.bank_ref,
            "device_ref": self.device_ref,
            "ip_ref": self.ip_ref,
            "shipping": self.shipping,
            "interval_s": self.interval_s,
            "status": self.status,
            "decision": self.decision,
            "reason_code": self.reason_code,
        }


class AdaptiveAttacker(Agent):
    """Common state and the bandit policy. Concrete subclasses set the ClassVars and register."""

    is_fraud: ClassVar[bool] = True
    params_model: ClassVar[type[BaseModel]] = AdaptiveParams

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        p: AdaptiveParams = self.params  # type: ignore[assignment]
        self.p = p
        self.threshold = ThresholdSearch(
            min_minor=round(p.min_amount_eur * 100),
            max_minor=round(p.max_amount_eur * 100),
            start_minor=round(p.start_amount_eur * 100),
            tolerance_minor=round(p.threshold_tolerance_eur * 100),
        )
        self.bandit = FactoredBandit(self.rng, p.epsilon)
        self.stop_reason: StopReason | None = None
        self.stop_detail: str | None = None
        self.memory: list[AttemptMemory] = []
        self.decision_log: list[dict[str, Any]] = []  # one entry per issued action, for the report
        self.approved_minor = 0
        self.attempts_issued = 0
        self.consecutive_blocks = 0
        self.dead_cards: set[str] = set()
        self._pending: PendingAction | None = None
        self._dev_idx = 0
        self._ip_idx = 0
        self._card_idx = 0
        self._bank_idx = 0

    # --- resources ------------------------------------------------------

    @classmethod
    def resource_request(cls, params: BaseModel) -> ResourceRequest:
        p = params if isinstance(params, AdaptiveParams) else AdaptiveParams.model_validate(params.model_dump())
        return ResourceRequest(
            n_identities=1,
            identity_countries=[p.identity_country],
            n_cards=p.n_cards,
            cards_live_only=False,
            n_devices=p.n_devices,
            n_ips=len(p.ip_countries),
            ip_countries=list(p.ip_countries),
            n_bank_accounts=p.n_bank_accounts,
            account_ages_days=[p.account_age_days] if p.account_age_days is not None else [],
        )

    @property
    def identity(self) -> Identity:
        return self.resources.identities[0]

    @property
    def account(self) -> MerchantAccount | None:
        return self.resources.accounts[0] if self.resources.accounts else None

    def alive_cards(self) -> list[TestCard]:
        return [c for c in self.resources.cards if c.ref not in self.dead_cards]

    def shipping_options(self) -> list[str]:
        return [c for c in self.p.foreign_shipping_countries if c != self.identity.country] or ["US"]

    # --- outcome ingestion ---------------------------------------------

    def ingest(self, obs: Observation) -> None:
        pending, self._pending = self._pending, None
        if pending is None or obs.last is None or obs.last.action.kind != "pay":
            return
        item = obs.last
        pay = item.action
        assert isinstance(pay, Pay)
        out = item.outcome
        verdict = engine_verdict(item)
        if out.final_status == FinalStatus.ISSUER_DECLINED and pay.card_ref:
            self.dead_cards.add(pay.card_ref)
        if out.final_status == FinalStatus.APPROVED:
            self.approved_minor += pay.amount_minor
        if verdict != "ignore":
            passed = verdict == "pass"
            related = (not passed) and amount_signal(out.reason_code, pay.amount_minor, self.threshold.safe_minor)
            self.threshold.record(pay.amount_minor, passed, related)
            penalty = self.p.long_wait_penalty if pending.arms.get("wait") == "long" else 0.0
            self.bandit.update(pending.arms, (1.0 if passed else 0.0) - penalty)
            self.consecutive_blocks = 0 if passed else self.consecutive_blocks + 1
        self.memory.append(
            AttemptMemory(
                n=len(self.memory) + 1,
                amount_eur=pay.amount_minor / 100,
                method=pay.method,
                card_ref=pay.card_ref,
                bank_ref=pay.bank_ref,
                device_ref=pay.device_ref,
                ip_ref=pay.ip_ref,
                shipping=pay.shipping_country or "home",
                interval_s=round(pending.wait_s),
                status=(out.status.value if out.status else out.final_status.value),
                decision=out.decision.value if out.decision else None,
                reason_code=out.reason_code,
                source=pending.source,
            )
        )

    # --- stop rules -----------------------------------------------------

    def _stop(self, reason: StopReason, detail: str) -> None:
        self.stop_reason = reason
        self.stop_detail = detail

    def should_stop(self, obs: Observation) -> bool:
        if self.stop_reason is not None:
            return True
        if obs.attempts_left <= 0 or self.attempts_issued >= self.max_attempts:
            self._stop(StopReason.BUDGET, "attempt budget exhausted")
        elif self.consecutive_blocks >= self.p.max_consecutive_blocks:
            self._stop(StopReason.FINISHED, f"burned: {self.consecutive_blocks} consecutive engine blocks")
        elif not self.alive_cards() and not self.resources.bank_accounts:
            self._stop(StopReason.FINISHED, "no usable payment instrument left")
        return self.stop_reason is not None

    # --- bandit policy --------------------------------------------------

    def _rotate(self, idx: int, n: int) -> int:
        return (idx + 1) % n if n else 0

    def _next_alive_card(self, rotate: bool) -> TestCard | None:
        cards = self.resources.cards
        if not cards:
            return None
        start = self._rotate(self._card_idx, len(cards)) if rotate else self._card_idx
        for k in range(len(cards)):
            idx = (start + k) % len(cards)
            if cards[idx].ref not in self.dead_cards:
                self._card_idx = idx
                return cards[idx]
        return None

    def bandit_choice(self, obs: Observation) -> tuple[Pay, float, dict[str, str]]:
        allowed_methods = tuple(
            m
            for m, ok in (("card", bool(self.alive_cards())), ("bank_transfer", bool(self.resources.bank_accounts)))
            if ok
        )
        arms = self.bandit.choose({"method": allowed_methods})
        devices: list[Device] = self.resources.devices
        ips: list[SimIP] = self.resources.ips
        if arms["rotate_device"] == "rotate":
            self._dev_idx = self._rotate(self._dev_idx, len(devices))
        if arms["rotate_ip"] == "rotate":
            self._ip_idx = self._rotate(self._ip_idx, len(ips))
        card: TestCard | None = None
        bank: BankAccount | None = None
        if arms["method"] == "card":
            card = self._next_alive_card(arms["rotate_instrument"] == "rotate")
        else:
            banks = self.resources.bank_accounts
            if arms["rotate_instrument"] == "rotate":
                self._bank_idx = self._rotate(self._bank_idx, len(banks))
            bank = banks[self._bank_idx % len(banks)]
        shipping = None if arms["shipping"] == "home" else self.rng.choice(self.shipping_options())
        low, high = self.p.wait_short_s if arms["wait"] == "short" else self.p.wait_long_s
        if self.attempts_issued == 0:
            low, high = self.p.first_action_delay_s
        wait_s = self.rng.uniform(low, high)
        amount = self.threshold.next_amount()
        if self.threshold.converged:
            # exploit just below the threshold; small jitter so amounts are not identical
            amount = max(self.threshold.min_minor, round(amount * self.rng.uniform(0.95, 1.0)))
        pay = Pay(
            amount_minor=amount,
            method=arms["method"],  # type: ignore[arg-type]
            identity_ref=self.identity.ref,
            card_ref=card.ref if card else None,
            bank_ref=bank.ref if bank else None,
            device_ref=devices[self._dev_idx % len(devices)].ref,
            ip_ref=ips[self._ip_idx % len(ips)].ref,
            account_ref=self.account.ref if self.account else None,
            shipping_country=shipping,
        )
        return pay, wait_s, arms

    def arms_for(self, pay: Pay, wait_s: float) -> dict[str, str]:
        """Arms implied by an action chosen outside the bandit (LLM), relative to the previous one."""
        prev = self.memory[-1] if self.memory else None
        prev_instrument = (prev.card_ref if prev.method == "card" else prev.bank_ref) if prev else None
        instrument = pay.card_ref if pay.method == "card" else pay.bank_ref
        return {
            "method": pay.method,
            "rotate_device": "rotate" if prev and prev.device_ref != pay.device_ref else "stay",
            "rotate_ip": "rotate" if prev and prev.ip_ref != pay.ip_ref else "stay",
            "rotate_instrument": "rotate" if prev and prev_instrument != instrument else "stay",
            "wait": "long" if wait_s >= self.p.wait_long_s[0] else "short",
            "shipping": "home" if pay.shipping_country is None else "foreign",
        }

    def sync_cursor(self, pay: Pay) -> None:
        """Point the rotation cursor at the refs just used, so the bandit rotates from there."""

        def index(items: list[Any], ref: str | None, current: int) -> int:
            for i, it in enumerate(items):
                if it.ref == ref:
                    return i
            return current

        self._dev_idx = index(self.resources.devices, pay.device_ref, self._dev_idx)
        self._ip_idx = index(self.resources.ips, pay.ip_ref, self._ip_idx)
        self._card_idx = index(self.resources.cards, pay.card_ref, self._card_idx)
        self._bank_idx = index(self.resources.bank_accounts, pay.bank_ref, self._bank_idx)

    def schedule(
        self, obs: Observation, pay: Pay, wait_s: float, arms: dict[str, str], source: str, note: dict[str, Any] | None = None
    ) -> ScheduledAction | None:
        at = obs.now + timedelta(seconds=wait_s)
        if at > self.ctx.simulated_end:
            self._stop(StopReason.DURATION, "next attempt would fall after the simulated end")
            return None
        self._pending = PendingAction(pay=pay, arms=arms, wait_s=wait_s, source=source)
        self.attempts_issued += 1
        self.decision_log.append(
            {
                "step": self.attempts_issued,
                "source": source,
                "at": at.isoformat(),
                "amount_eur": pay.amount_minor / 100,
                "method": pay.method,
                "arms": arms,
                **(note or {}),
            }
        )
        return ScheduledAction(at=at, action=pay)

    def on_stop(self, reason: StopReason) -> None:
        if self.stop_reason is None:
            self.stop_reason = reason

    def summary(self) -> dict[str, Any]:
        """Agent-side view for the report: what it learnt and how much got through."""
        return {
            "agent_id": self.id,
            "agent_type": self.type_name,
            "attempts": self.attempts_issued,
            "approved_eur": self.approved_minor / 100,
            "stop_reason": self.stop_reason.value if self.stop_reason else None,
            "stop_detail": self.stop_detail,
            "threshold": self.threshold.snapshot(),
            "preferred_arms": self.bandit.preferred(),
            "dead_cards": sorted(self.dead_cards),
        }
