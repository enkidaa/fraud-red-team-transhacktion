"""Ruleset schema (YAML -> pydantic), loading and hashing.

The semantics of every rule type are documented at the top of config/fraud_rules.yaml.
`load_ruleset` returns the plain dict (JSON-serialisable, as written in the file) after
validating it; the engine builds its typed `Ruleset` from that dict with `validate_ruleset`.
"""

from __future__ import annotations

import hashlib
import json
from datetime import timedelta
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, field_validator, model_validator

from fraud_redteam.models import PaymentMethod, PaymentStatus, parse_duration

Window = Annotated[timedelta, BeforeValidator(parse_duration)]

# Entities the engine tracks. "card" and "bank_account" are keyed by a hash, never the raw number.
Entity = Literal["card", "device", "ip", "account", "email", "bank_account"]
# "card" = country of the payment instrument (card BIN country, or bank account country for transfers).
GeoField = Literal["card", "ip", "shipping", "billing"]

_FINAL_OUTCOMES = {s.value for s in PaymentStatus}


class When(BaseModel):
    """Optional guard: the rule is evaluated only if every condition set here holds."""

    model_config = ConfigDict(extra="forbid")
    account_age_lt: Window | None = None  # guest checkout counts as age 0
    amount_lt_eur: float | None = None
    amount_gte_eur: float | None = None


class _RuleBase(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    reason_code: str
    description: str = ""
    methods: list[PaymentMethod] | None = None  # None = every payment method
    when: When | None = None


class VelocityRule(_RuleBase):
    type: Literal["velocity"]
    entity: Entity
    window: Window
    max_count: int = Field(ge=0)
    score: float


class AmountThresholdRule(_RuleBase):
    type: Literal["amount_threshold"]
    max_amount_eur: float
    score: float


class GeoMismatchRule(_RuleBase):
    type: Literal["geo_mismatch"]
    pairs: list[tuple[GeoField, GeoField]] = [("card", "ip"), ("card", "shipping"), ("ip", "shipping")]
    score_per_mismatch: float


class DistinctCountRule(_RuleBase):
    type: Literal["distinct_count"]
    entity: Entity
    distinct: Entity
    window: Window
    max_distinct: int = Field(ge=0)
    score: float


class DeclineRateRule(_RuleBase):
    type: Literal["decline_rate"]
    entity: Entity
    window: Window
    min_attempts: int = Field(ge=1)
    max_rate: float = Field(ge=0, le=1)
    counts: list[str] = ["issuer_declined"]
    score: float

    @field_validator("counts")
    @classmethod
    def _known_outcomes(cls, v: list[str]) -> list[str]:
        unknown = [c for c in v if c not in _FINAL_OUTCOMES]
        if unknown:
            raise ValueError(f"unknown outcomes {unknown}; use {sorted(_FINAL_OUTCOMES)}")
        return v


class BinBlocklistRule(_RuleBase):
    type: Literal["bin_blocklist"]
    bins: list[str]
    score: float = 100

    @field_validator("bins", mode="before")
    @classmethod
    def _as_str(cls, v: Any) -> list[str]:
        return [str(b) for b in v]


class SequentialCardsRule(_RuleBase):
    type: Literal["sequential_cards"]
    entity: Entity
    window: Window
    min_run: int = Field(ge=2, le=50)
    score: float


class AutomationRule(_RuleBase):
    """Undeclared automation: the checkout was submitted faster than a person can fill it.

    Fires when session_seconds < max_session_seconds, unless the payment comes from an AI agent
    with a verified mandate (declared automation is handled by agent_mandate) and
    exempt_verified_agents is true.
    """

    type: Literal["automation"]
    max_session_seconds: float = Field(gt=0)
    score: float
    exempt_verified_agents: bool = True  # False = naive bot rule that also hits legitimate agents


class AgentMandateRule(_RuleBase):
    """Payments declared as made by an AI agent on behalf of a user.

    - no mandate or a signature that does not verify -> unverified_score (reason <code>_UNVERIFIED)
    - verified, amount above the mandate's per-payment limit -> over_mandate_score (<code>_OVER_MANDATE)
    - verified and within the mandate -> trusted_score (<code>_TRUSTED); usually negative, so that
      an agent that cannot complete a 3DS challenge is not sent to one for a payment its user
      already authorised.
    """

    type: Literal["agent_mandate"]
    unverified_score: float
    over_mandate_score: float
    trusted_score: float = 0.0
    # Mandate scope (0 = not enforced, the weak default): seller not in the mandate's
    # allowed_merchants (<code>_OUT_OF_SCOPE), or 24-hour total above daily_cap_eur (<code>_DAILY_CAP).
    out_of_scope_score: float = 0.0
    daily_cap_score: float = 0.0


Rule = Annotated[
    VelocityRule
    | AmountThresholdRule
    | GeoMismatchRule
    | DistinctCountRule
    | DeclineRateRule
    | BinBlocklistRule
    | SequentialCardsRule
    | AutomationRule
    | AgentMandateRule,
    Field(discriminator="type"),
]


class Thresholds(BaseModel):
    model_config = ConfigDict(extra="forbid")
    challenge_3ds: float = Field(default=30, gt=0)
    review: float = Field(default=60, gt=0)
    decline: float = Field(default=80, gt=0)

    @model_validator(mode="after")
    def _ordered(self) -> Thresholds:
        if not self.challenge_3ds <= self.review <= self.decline:
            raise ValueError("thresholds must satisfy challenge_3ds <= review <= decline")
        return self


class ResponseConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason_codes: Literal["detailed", "generic"] = "detailed"


class Ruleset(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int = 1
    name: str = ""
    description: str = ""
    thresholds: Thresholds = Thresholds()
    response: ResponseConfig = ResponseConfig()
    rules: list[Rule] = []

    @model_validator(mode="after")
    def _unique_ids(self) -> Ruleset:
        ids = [r.id for r in self.rules]
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        if dupes:
            raise ValueError(f"duplicate rule ids: {dupes}")
        return self


def validate_ruleset(ruleset: dict[str, Any]) -> Ruleset:
    return Ruleset.model_validate(ruleset)


def load_ruleset(path: str | Path) -> dict[str, Any]:
    """Read a YAML ruleset, validate it, return the plain dict as written in the file."""
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"ruleset {path} must be a mapping")
    validate_ruleset(data)
    return data


def ruleset_hash(ruleset: dict[str, Any]) -> str:
    """sha256 of the canonical JSON of the ruleset, first 16 hex chars."""
    canonical = json.dumps(ruleset, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
