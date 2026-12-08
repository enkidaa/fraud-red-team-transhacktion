"""Helpers shared by the scripted (fraud) and benign agents. No agent is registered here."""

from __future__ import annotations

import random
from datetime import datetime, timedelta
from typing import Annotated, Any, TypeVar

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from fraud_redteam.agents.base import Agent
from fraud_redteam.models import (
    BLOCKED_BY_ENGINE,
    AgentResources,
    HistoryItem,
    MerchantAccount,
    Observation,
    Pay,
    ScheduledAction,
)

T = TypeVar("T")


def _ordered_range(v: tuple[float, float]) -> tuple[float, float]:
    low, high = v
    if low < 0 or low > high:
        raise ValueError("range must be [low, high] with 0 <= low <= high")
    return v


def _hours_window(v: tuple[int, int]) -> tuple[int, int]:
    start, end = v
    if not 0 <= start < end <= 24:
        raise ValueError("active_hours must be [start, end] with 0 <= start < end <= 24")
    return v


FloatRange = Annotated[tuple[float, float], AfterValidator(_ordered_range)]
HoursWindow = Annotated[tuple[int, int], AfterValidator(_hours_window)]
Share = Annotated[float, Field(ge=0.0, le=1.0)]
CountryCode = Annotated[str, Field(pattern=r"^[A-Z]{2}$")]


class AgentParams(BaseModel):
    """Base of every scripted/benign params model. Unknown keys in a scenario are an error."""

    model_config = ConfigDict(extra="forbid")
    # Attempt budget of one agent instance; the orchestrator should pass it as Agent(max_attempts=...).
    max_attempts: int = Field(default=100, ge=1, le=10_000)


def engine_blocked(item: HistoryItem | None) -> bool:
    """True when OUR fraud engine stopped the action (decline, review, failed 3DS)."""
    return item is not None and item.outcome.final_status in BLOCKED_BY_ENGINE


def cycle(items: list[T], i: int) -> T:
    return items[i % len(items)]


def next_active_time(at: datetime, active_hours: tuple[int, int], rng: random.Random) -> datetime:
    """Move `at` into the daily [start, end) hour window (UTC); unchanged if already inside."""
    start_h, end_h = active_hours
    if start_h <= at.hour < end_h:
        return at
    day = at.date() if at.hour < start_h else at.date() + timedelta(days=1)
    base = datetime(day.year, day.month, day.day, start_h, tzinfo=at.tzinfo)
    spread_s = min(3, end_h - start_h) * 3600
    return base + timedelta(seconds=rng.uniform(0, spread_s))


def account_for(resources: AgentResources, identity_ref: str) -> MerchantAccount | None:
    for acct in resources.accounts:
        if acct.identity_ref == identity_ref:
            return acct
    return None


def spread(low: float, high: float, n: int) -> list[float]:
    """n evenly spaced values in [low, high] (deterministic, used in resource_request)."""
    if n <= 1:
        return [low]
    step = (high - low) / (n - 1)
    return [round(low + i * step, 2) for i in range(n)]


class ScriptedAgent(Agent):
    """Common bookkeeping: consecutive engine blocks, attempts issued, run-end cut-off."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.params = self.coerce_params(self.params)
        self.issued = 0
        self.consecutive_blocks = 0
        self.total_blocks = 0

    @classmethod
    def coerce_params(cls, params: BaseModel | dict[str, Any]) -> Any:
        if isinstance(params, cls.params_model):
            return params
        if isinstance(params, BaseModel):
            params = params.model_dump()
        return cls.params_model.model_validate(params)

    def observe(self, obs: Observation) -> bool:
        """Update counters from obs.last; False when the agent must stop (no attempts left)."""
        if obs.last is not None:
            if engine_blocked(obs.last):
                self.consecutive_blocks += 1
                self.total_blocks += 1
            else:
                self.consecutive_blocks = 0
        return obs.attempts_left > 0 and self.issued < self.max_attempts

    def emit(self, obs: Observation, at: datetime, action: Pay) -> ScheduledAction | None:
        """Schedule an action at max(at, now); None if it would fall after the simulated end."""
        at = max(at, obs.now)
        if at > self.ctx.simulated_end:
            return None
        self.issued += 1
        return ScheduledAction(at=at, action=action)

    def card_or_bank(self, identity_ref: str, bank_share: float, card_ref: str | None = None) -> dict[str, Any]:
        """Payment-method kwargs for Pay: the identity's bank account with probability
        bank_share (when it has one), else card_ref (default: a card from the pool)."""
        banks = [b for b in self.resources.bank_accounts if b.holder_ref == identity_ref]
        cards = self.resources.cards
        use_bank = bool(banks) and (not cards or self.rng.random() < bank_share)
        if use_bank:
            return {"method": "bank_transfer", "bank_ref": self.rng.choice(banks).ref}
        return {"method": "card", "card_ref": card_ref or self.rng.choice(cards).ref}
