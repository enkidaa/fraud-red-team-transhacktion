"""Shared contracts. Every module imports its data types from here.

Two families of models live here and must never be mixed:
- WIRE models (PaymentRequest, AccountCreateRequest, ...): what the target sees.
  They have extra="forbid" and no ground-truth field.
- RED-TEAM models (GroundTruth, TransactionRecord, Finding, Report, ...): stay on our side.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_serializer, field_validator

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class Decision(StrEnum):
    """Decision of the fraud engine."""

    APPROVE = "approve"
    CHALLENGE_3DS = "challenge_3ds"
    REVIEW = "review"
    DECLINE = "decline"


class PaymentStatus(StrEnum):
    """Status the target returns for a payment (what a black-box attacker sees)."""

    APPROVED = "approved"
    DECLINED = "declined"  # declined by the fraud engine
    IN_REVIEW = "in_review"  # held for manual review
    CHALLENGE_REQUIRED = "challenge_required"  # waiting for the 3DS / SCA result
    CHALLENGE_FAILED = "challenge_failed"
    ISSUER_DECLINED = "issuer_declined"  # engine approved, issuer refused (dead card, no funds)
    RAIL_DECLINED = "rail_declined"  # engine approved, rail refused (Stripe Radar block, OBP failure)
    ERROR = "error"


class FinalStatus(StrEnum):
    """Final status of one action, as stored by the collector."""

    APPROVED = "approved"
    DECLINED = "declined"
    HELD_FOR_REVIEW = "held_for_review"
    CHALLENGE_FAILED = "challenge_failed"
    ISSUER_DECLINED = "issuer_declined"
    RAIL_DECLINED = "rail_declined"
    COMPLETED = "completed"  # non-payment action succeeded (e.g. account created)
    FAILED = "failed"  # non-payment action failed
    DRY_RUN = "dry_run"
    ERROR = "error"


# Final statuses that count as "stopped by OUR fraud engine". Detection rate, false
# positives, precision and time-to-detect use exactly this set, on payment rows only.
BLOCKED_BY_ENGINE: frozenset[FinalStatus] = frozenset(
    {FinalStatus.DECLINED, FinalStatus.HELD_FOR_REVIEW, FinalStatus.CHALLENGE_FAILED}
)
# Rows excluded from every numerator and denominator of the engine metrics.
EXCLUDED_FROM_METRICS: frozenset[FinalStatus] = frozenset(
    {FinalStatus.DRY_RUN, FinalStatus.ERROR, FinalStatus.COMPLETED, FinalStatus.FAILED}
)

PaymentMethod = Literal["card", "bank_transfer"]
Rail = Literal["stripe", "obp", "simulated"]
Severity = Literal["critical", "high", "medium", "low"]

# ---------------------------------------------------------------------------
# Durations ("30s", "15m", "6h", "30d")
# ---------------------------------------------------------------------------

_DURATION_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smhd])\s*$")
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_duration(value: str | int | float | timedelta) -> timedelta:
    if isinstance(value, timedelta):
        return value
    if isinstance(value, (int, float)):
        return timedelta(seconds=float(value))
    match = _DURATION_RE.match(value)
    if not match:
        raise ValueError(f"invalid duration {value!r}: use e.g. 30s, 15m, 6h, 30d")
    return timedelta(seconds=float(match.group(1)) * _UNIT_SECONDS[match.group(2)])


Duration = Annotated[timedelta, Field(description="duration such as 30s, 15m, 6h, 30d")]

# ---------------------------------------------------------------------------
# Simulated resources (red-team side; never sent as such)
# ---------------------------------------------------------------------------


class Address(BaseModel):
    model_config = ConfigDict(frozen=True)
    line1: str
    city: str
    postal_code: str
    country: str  # ISO 3166-1 alpha-2


class Identity(BaseModel):
    ref: str  # "id_003"
    name: str
    email: str  # always on a reserved domain (example.com / .test)
    country: str
    address: Address


class TestCard(BaseModel):
    __test__ = False  # not a pytest test class

    ref: str  # "card_007"
    pan: SecretStr  # never logged; reveal only to build the wire payload
    bin: str
    last4: str
    brand: str
    country: str
    funding: Literal["credit", "debit", "prepaid"]
    exp_month: int
    exp_year: int
    fingerprint: str  # HMAC-SHA256 of the PAN, key derived from the seed
    issuer_live: bool  # property of the card, see simulation.cards.issuer_live


class Device(BaseModel):
    ref: str
    device_id: str  # opaque id sent to the target


class SimIP(BaseModel):
    ref: str
    ip: str  # inside 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24
    country: str  # simulated geolocation


class BankAccount(BaseModel):
    ref: str
    account_number: str  # fake, "SIM" + digits; mapped to a real sandbox account by the OBP rail
    country: str
    holder_ref: str  # identity ref


class MerchantAccount(BaseModel):
    """An account at the target (merchant customer account), pre-created at bootstrap."""

    ref: str
    identity_ref: str
    age_days: float  # account age at simulated_start
    target_account_id: str | None = None  # filled after creation at the target


class AgentResources(BaseModel):
    identities: list[Identity] = []
    cards: list[TestCard] = []
    devices: list[Device] = []
    ips: list[SimIP] = []
    bank_accounts: list[BankAccount] = []
    accounts: list[MerchantAccount] = []


class ResourceRequest(BaseModel):
    """What an agent type needs; the orchestrator's resource factory fulfils it."""

    n_identities: int = 1
    identity_countries: list[str] | None = None  # None = default mix
    n_cards: int = 1
    card_countries: list[str] | None = None  # None = same as identity country
    cards_live_only: bool = True  # legit agents: True; attackers may get dead cards
    cards_sequential: bool = False  # BIN enumeration: consecutive PANs on one BIN
    n_devices: int = 1
    n_ips: int = 1
    ip_countries: list[str] | None = None  # None = same as identity country
    n_bank_accounts: int = 0
    account_ages_days: list[float] = []  # one merchant account per entry, created at bootstrap


# ---------------------------------------------------------------------------
# Actions (closed action space; resources are referenced, never inlined)
# ---------------------------------------------------------------------------


Actor = Literal["human", "ai_agent"]


class Mandate(BaseModel):
    """What a user authorised an AI shopping agent to do, signed by a trust anchor.

    In the simulation the signature is an HMAC from fraud_redteam.agentic (a simulated agent
    registry); in production this role is played by network agent tokens or signed mandates.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)
    agent_id: str
    max_amount_eur: float = Field(gt=0)  # per payment
    signature: str
    # Optional scope, covered by the signature when set:
    daily_cap_eur: float | None = Field(default=None, gt=0)  # total per 24 hours
    allowed_merchants: tuple[str, ...] | None = None  # sellers (or "category:seller") the user approved


class Pay(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["pay"] = "pay"
    amount_minor: int = Field(gt=0)
    currency: str = "EUR"
    method: PaymentMethod = "card"
    identity_ref: str
    card_ref: str | None = None  # required when method == "card"
    bank_ref: str | None = None  # required when method == "bank_transfer"
    device_ref: str
    ip_ref: str
    account_ref: str | None = None  # merchant account; None = guest checkout
    shipping_country: str | None = None  # None = identity country
    # Who is paying (agentic commerce). Humans leave these at their defaults.
    actor: Actor = "human"  # declared by the client
    session_seconds: float | None = None  # checkout page load -> submit; None = human-like default
    mandate: Mandate | None = None  # AI agents acting for a user
    merchant_id: str | None = None  # marketplace seller paid; None = the shop itself


class CreateAccount(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["create_account"] = "create_account"
    account_ref: str  # new ref chosen by the agent
    identity_ref: str
    device_ref: str
    ip_ref: str


Action = Annotated[Pay | CreateAccount, Field(discriminator="kind")]


class GroundTruth(BaseModel):
    is_fraud: bool
    scenario: str
    agent_type: str


class ScheduledAction(BaseModel):
    at: datetime  # simulated time, >= now
    action: Action
    label_override: GroundTruth | None = None  # e.g. only the disputed purchase is fraud


# ---------------------------------------------------------------------------
# WIRE models: what the target sees. No ground truth, ever.
# ---------------------------------------------------------------------------


class CardPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)
    pan: SecretStr
    exp_month: int
    exp_year: int

    @field_serializer("pan", when_used="always")
    def _reveal_only_on_request(self, pan: SecretStr, info: Any) -> str:
        context = info.context or {}
        return pan.get_secret_value() if context.get("reveal_pan") else "**********"


class BankPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    account_number: str
    country: str


class PaymentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)
    idempotency_key: str
    amount_minor: int = Field(gt=0)
    currency: str = "EUR"
    method: PaymentMethod
    card: CardPayload | None = None
    bank: BankPayload | None = None
    account_id: str | None = None  # merchant account id at the target
    email: str
    device_id: str
    ip: str
    ip_country: str
    billing_address: Address
    shipping_address: Address
    timestamp: datetime  # simulated, UTC
    actor: Actor = "human"  # declared client type: a person or an AI agent acting for one
    session_seconds: float | None = None  # time from checkout page load to submit
    mandate: Mandate | None = None  # signed authorisation of an AI agent
    merchant_id: str | None = None  # marketplace seller paid; None = the shop itself

    def wire_json(self) -> dict[str, Any]:
        """The JSON body actually sent to the target (PAN revealed)."""
        return self.model_dump(mode="json", context={"reveal_pan": True})


class SettlementInfo(BaseModel):
    rail: Rail
    status: Literal["settled", "issuer_declined", "rail_declined", "error", "pending"]
    ref: str | None = None  # Stripe PaymentIntent id / OBP transaction request id
    live: bool = False  # True when a real sandbox call was made
    detail: dict[str, Any] = {}  # e.g. Radar outcome, OBP status


class PaymentResponse(BaseModel):
    payment_id: str
    status: PaymentStatus
    decision: Decision | None = None  # engine decision; None in dry run
    reason_code: str
    challenge_id: str | None = None
    settlement: SettlementInfo | None = None


class AccountCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    email: str
    name: str
    country: str
    device_id: str
    ip: str
    ip_country: str
    timestamp: datetime  # simulated creation time; may precede simulated_start (bootstrap)


class AccountResponse(BaseModel):
    account_id: str
    created_at: datetime


class ThreeDSResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    challenge_id: str
    passed: bool
    timestamp: datetime


# ---------------------------------------------------------------------------
# Settlement (target-internal: the merchant settles approved payments on a rail)
# ---------------------------------------------------------------------------


class CardInfo(BaseModel):
    bin: str
    last4: str
    brand: str
    country: str
    funding: str
    issuer_live: bool


class SettlementRequest(BaseModel):
    payment_id: str
    idempotency_key: str
    method: PaymentMethod
    amount_minor: int
    currency: str
    card: CardInfo | None = None
    bank: BankPayload | None = None
    description: str
    metadata: dict[str, str] = {}  # opaque only: run id, payment id, simulated ip_country


class SettlementResult(SettlementInfo):
    pass


# ---------------------------------------------------------------------------
# Agent <-> orchestrator
# ---------------------------------------------------------------------------


class Outcome(BaseModel):
    action_kind: Literal["pay", "create_account"]
    ok: bool
    final_status: FinalStatus
    payment_id: str | None = None
    status: PaymentStatus | None = None
    decision: Decision | None = None
    reason_code: str | None = None
    three_ds_passed: bool | None = None
    settlement: SettlementInfo | None = None
    account_ref: str | None = None
    error: str | None = None


class HistoryItem(BaseModel):
    at: datetime
    action: Action
    outcome: Outcome


class Observation(BaseModel):
    now: datetime
    last: HistoryItem | None = None
    history: list[HistoryItem] = []  # most recent last, at most N items
    attempts_left: int
    approved_amount_minor: int = 0  # sum approved so far for this agent


class StopReason(StrEnum):
    FINISHED = "finished"
    DURATION = "simulated_duration_reached"
    BUDGET = "transaction_budget_exhausted"
    WALL_CLOCK = "wall_clock_budget_exhausted"
    KILL_SWITCH = "kill_switch"
    LLM_REFUSAL = "llm_refusal"
    ERROR = "error"


# ---------------------------------------------------------------------------
# Scenario
# ---------------------------------------------------------------------------


class Budget(BaseModel):
    max_transactions: int = 500
    max_wall_clock: Duration = timedelta(seconds=300)
    max_llm_calls: int = 40

    @field_validator("max_wall_clock", mode="before")
    @classmethod
    def _parse_wall_clock(cls, v: Any) -> timedelta:
        return parse_duration(v)


class ThreeDSConfig(BaseModel):
    pass_probability_legit: float = 0.95
    pass_probability_fraud: float = 0.10


class RailConfig(BaseModel):
    enabled: bool = False
    max_live_calls: int = 10  # beyond this, settlement falls back to the simulated rail


class SettlementConfig(BaseModel):
    stripe: RailConfig = RailConfig()
    obp: RailConfig = RailConfig()


class AgentSpec(BaseModel):
    type: str
    count: int = 1
    start_offset: Duration = timedelta(0)
    params: dict[str, Any] = {}

    @field_validator("start_offset", mode="before")
    @classmethod
    def _parse_offset(cls, v: Any) -> timedelta:
        return parse_duration(v)


class Expectations(BaseModel):
    max_fraud_approved: int | None = None
    max_fraud_approved_amount_eur: float | None = None
    min_detection_rate: float | None = None
    max_false_positive_rate: float | None = None


class ScenarioConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: int = 1
    id: str
    description: str = ""
    target: str = "mock-local"  # key of config/safety.yaml -> targets
    seed: int = 42
    simulated_start: datetime = datetime.fromisoformat("2026-01-05T08:00:00+00:00")
    simulated_duration: Duration = timedelta(hours=6)
    budget: Budget = Budget()
    three_ds: ThreeDSConfig = ThreeDSConfig()
    fraud_rules: str = "config/fraud_rules.yaml"
    settlement: SettlementConfig = SettlementConfig()
    agents: list[AgentSpec]
    expectations: Expectations = Expectations()

    @field_validator("simulated_duration", mode="before")
    @classmethod
    def _parse_duration(cls, v: Any) -> timedelta:
        return parse_duration(v)


# ---------------------------------------------------------------------------
# Collector
# ---------------------------------------------------------------------------


class RunInfo(BaseModel):
    run_id: str
    scenario_id: str
    seed: int
    target: str
    dry_run: bool
    status: Literal["running", "finished", "truncated", "failed"] = "running"
    started_at: datetime
    finished_at: datetime | None = None
    stop_reason: str | None = None
    scenario: dict[str, Any] = {}
    rules: dict[str, Any] = {}  # full ruleset snapshot
    rules_hash: str | None = None


class AgentInfo(BaseModel):
    run_id: str
    agent_id: str
    agent_type: str
    persona: str
    is_fraud: bool
    scenario_label: str
    params: dict[str, Any] = {}


class TransactionRecord(BaseModel):
    run_id: str
    seq: int
    agent_id: str
    agent_type: str
    sim_ts: datetime
    wall_ts: datetime
    action_kind: Literal["pay", "create_account"]
    method: PaymentMethod | None = None
    amount_minor: int | None = None
    currency: str | None = None
    card_fingerprint: str | None = None
    card_bin: str | None = None
    card_last4: str | None = None
    card_country: str | None = None
    bank_account_ref: str | None = None
    identity_ref: str | None = None
    account_ref: str | None = None
    device_ref: str | None = None
    ip: str | None = None
    ip_country: str | None = None
    billing_country: str | None = None
    shipping_country: str | None = None
    payment_id: str | None = None
    status: PaymentStatus | None = None
    decision: Decision | None = None
    reason_code: str | None = None
    three_ds_passed: bool | None = None
    final_status: FinalStatus
    settlement_rail: Rail | None = None
    settlement_status: str | None = None
    settlement_ref: str | None = None
    settlement_live: bool = False
    settlement_detail: dict[str, Any] = {}
    is_fraud: bool
    scenario_label: str
    is_warmup: bool = False

    @property
    def amount_eur(self) -> float:
        return (self.amount_minor or 0) / 100


# ---------------------------------------------------------------------------
# Analysis and report
# ---------------------------------------------------------------------------


class MetricSet(BaseModel):
    scope: str  # "overall" or a scenario label
    n_payments: int = 0
    n_fraud: int = 0
    n_legit: int = 0
    detection_rate: float | None = None  # fraud blocked by engine / fraud
    end_to_end_block_rate: float | None = None  # fraud not approved by anyone / fraud
    false_positive_rate: float | None = None  # legit blocked by engine / legit
    legit_challenge_rate: float | None = None  # legit that got a 3DS challenge / legit
    precision: float | None = None  # fraud blocked / all blocked by engine
    fraud_approved_count: int = 0
    simulated_loss_minor: int = 0  # sum of approved fraudulent amounts
    time_to_detect_attempts: float | None = None  # mean attempts before first engine block per fraud agent
    time_to_detect_sim_seconds: float | None = None
    live_settlements: int = 0
    # Money view: what the fraud cost and what blocking honest customers cost (same rows as above).
    fraud_attempted_amount_minor: int = 0  # all fraudulent amounts attempted
    legit_amount_minor: int = 0  # all legitimate amounts attempted
    legit_blocked_amount_minor: int = 0  # honest sales blocked by our engine ("good customers turned away")
    legit_challenged_amount_minor: int = 0  # honest sales sent to a 3DS challenge (friction)
    protection_score: float | None = None  # 0-100, see analysis.metrics.protection_score


class FairnessGroup(BaseModel):
    """How one synthetic customer profile is treated by the engine (false positives by profile)."""

    profile: str  # scenario label of the legitimate agent type (synthetic profile)
    n_payments: int
    blocked: int
    challenged: int
    block_rate: float | None
    challenge_rate: float | None
    blocked_amount_minor: int
    ratio_vs_reference: float | None  # block rate / reference profile block rate
    flagged: bool
    note: str = ""


class Condition(BaseModel):
    dimension: str  # e.g. amount_eur, attempts_per_card_1h, ip_country != card_country
    operator: Literal["<", "<=", ">", ">=", "==", "!=", "in", "not in"]
    value: Any
    entity: str | None = None
    window: str | None = None


class Finding(BaseModel):
    finding_key: str  # stable across runs, for compare
    title: str
    severity: Severity
    scenario: str
    description: str
    conditions: list[Condition]
    evidence: list[str]  # payment ids / "run:seq"
    impact_minor: int
    countermeasure: str = Field(min_length=1)  # mandatory (constraint 6)
    radar_rule: str | None = None  # equivalent Stripe Radar rule, when one exists
    obp_control: str | None = None  # equivalent Open Bank Project control, when one exists

    @field_validator("countermeasure")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("every finding needs a countermeasure")
        return v


class InferredRule(BaseModel):
    conditions: list[Condition]
    decision: Decision
    confidence: float
    samples: int
    matched_rule_id: str | None = None
    true_value: Any = None
    abs_error: float | None = None


class FalsePositiveGroup(BaseModel):
    persona: str
    reason_code: str
    count: int
    examples: list[str] = []


class Report(BaseModel):
    run: RunInfo
    generated_at: datetime
    executive_summary: list[str]  # 1. management summary bullets
    findings: list[Finding]  # 2. vulnerability map
    metrics_overall: MetricSet  # 3. metrics
    metrics_by_scenario: list[MetricSet]
    false_positives: list[FalsePositiveGroup]  # 4. false-positive analysis
    fairness: list[FairnessGroup] = []  # 4b. treatment of each legitimate profile
    inferred_rules: list[InferredRule] = []  # 5. inferred vs real rules
    recommendations: list[str]  # 6. prioritised recommendations
    live_settlements: list[dict[str, Any]] = []  # Stripe / OBP calls made during the run
    expectations_passed: bool | None = None
    expectation_failures: list[str] = []


class ComparisonItem(BaseModel):
    finding_key: str
    title: str
    state: Literal["closed", "new", "persistent"]


class Comparison(BaseModel):
    run_a: str
    run_b: str
    findings: list[ComparisonItem]
    metric_deltas: dict[str, dict[str, float | None]]  # scope -> metric -> b - a
