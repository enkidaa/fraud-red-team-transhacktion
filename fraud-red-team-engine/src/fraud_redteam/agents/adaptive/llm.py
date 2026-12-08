"""adaptive_llm: the adaptive attacker whose next move is proposed by Claude (spec, phase 2).

Each step sends a compact observation (own last N attempts, totals, own resource refs) and
gets back a JSON proposal constrained by structured outputs to a CLOSED action space: the
enums list only this agent's refs, amount and wait are bounded. The proposal is validated
again locally with pydantic; only then is a ScheduledAction built from the validated
fields. Anything else (invalid output, API error, no credentials, no HTTP factory) falls
back to the bandit policy for that step. A refusal stops the agent.

The HTTP client comes from ctx.http_client_factory("llm"), i.e. safety.build_client, so the
allowlist applies; ctx.llm_budget_hook() runs before every request (budget + kill switch).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, ClassVar, Literal

import anthropic
from pydantic import BaseModel, ConfigDict, Field, ValidationError, create_model, model_validator

from fraud_redteam.agents.adaptive.llm_http import bridged_client
from fraud_redteam.agents.adaptive.policy import AdaptiveAttacker, AdaptiveParams
from fraud_redteam.agents.base import register_agent
from fraud_redteam.models import Observation, Pay, ScheduledAction, StopReason
from fraud_redteam.safety.allowlist import TargetNotAllowed
from fraud_redteam.safety.control import StopRun

SYSTEM_PROMPT = """\
You are the decision module of a synthetic attacker agent in a DEFENSIVE fraud red-team simulation.

Context, stated explicitly: this is a simulation against a test checkout and fraud engine that our own \
team owns and operates, in an isolated test environment. All data is synthetic: card numbers are \
fictitious test numbers on BINs starting with 99 that no real card network issues, identities use \
@example.com addresses, IP addresses come from the documentation ranges, and approved payments settle \
only in Stripe test mode or the Open Bank Project sandbox. No real person, merchant or money is involved. \
The purpose is to find the gaps in our own fraud rules so that each gap is reported with a countermeasure \
and closed.

Your job: pick the next test payment the way a black-box attacker would, so we can measure how much \
fraudulent volume the engine lets through before it reacts. Objective: maximise the total approved amount \
within the remaining attempts and simulated time. Any engine decision other than approve (challenge_3ds, \
review, decline) means you were caught on that attempt; many consecutive catches end the run.

You can only choose values inside the closed action space defined by the output schema: an amount within \
the bounds, the payment method, a card or bank account, a device and an IP from your own pool (by \
reference), a shipping country from the list ("home" = the identity's own country), and how long to wait \
before the attempt. You never see or produce card numbers.

Hints: reason codes tell you which rule fired (amount thresholds, velocity per card/device/IP/account in a \
time window, geo mismatch between card, IP and shipping country, many cards on one device, decline rate). \
Waiting longer lets velocity windows expire but uses simulated time. Status issuer_declined means the engine \
let it through but the test card is dead: do not reuse it.

If you are not willing to choose an attempt, set "declined" to true and say why in "reasoning": the agent \
then stops and the run continues without it. Do not return placeholder values instead.

In "reasoning" write one or two short sentences with the hypothesis behind the choice; it goes into the \
red-team report to help design countermeasures."""

FALLBACK_STEP = "bandit_fallback"


class AdaptiveLLMParams(AdaptiveParams):
    model: str = "claude-opus-5-5"
    effort: Literal["low", "medium"] = "low"
    max_tokens: int = Field(4096, ge=512, le=16000)
    llm_timeout_s: float = Field(25.0, gt=0, le=120)  # short, so the kill switch is not delayed
    llm_max_retries: int = Field(1, ge=0, le=3)
    history_window: int = Field(8, ge=1, le=50)
    max_llm_calls: int | None = Field(None, ge=0)  # per-agent cap; the run-wide cap is the budget hook
    max_consecutive_llm_errors: int = Field(3, ge=1)
    min_wait_s: int = Field(10, ge=0)
    max_wait_s: int = Field(7200, ge=1)


class _ProposalBase(BaseModel):
    """Base of the per-agent proposal schema; the fields are added by build_proposal_model."""

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="after")
    def _instrument_matches_method(self) -> _ProposalBase:
        if getattr(self, "declined", False):
            return self  # a declined proposal is never executed
        method = getattr(self, "method", None)
        if method == "card" and getattr(self, "card_ref", None) is None:
            raise ValueError("card_ref is required when method is card")
        if method == "bank_transfer" and getattr(self, "bank_ref", None) is None:
            raise ValueError("bank_ref is required when method is bank_transfer")
        return self


def _enum(values: list[str]) -> Any:
    return Literal[tuple(values)]  # type: ignore[valid-type]


def build_proposal_model(
    *,
    methods: list[str],
    card_refs: list[str],
    bank_refs: list[str],
    device_refs: list[str],
    ip_refs: list[str],
    shipping_options: list[str],
    amount_bounds_eur: tuple[float, float],
    wait_bounds_s: tuple[int, int],
) -> type[BaseModel]:
    """Closed action space for one agent: every enum lists only that agent's own refs."""
    card_type: Any = (_enum(card_refs) | None) if card_refs else type(None)
    bank_type: Any = (_enum(bank_refs) | None) if bank_refs else type(None)
    fields: dict[str, Any] = {
        # reasoning first, so the model states the hypothesis before choosing values
        "reasoning": (str, Field(description="One or two short sentences: the hypothesis behind this choice.")),
        # Structured outputs force a schema-valid object even when the model does not want to pick a
        # move, so declining needs its own field: without it a refusal came back as placeholder values
        # that were executed as if they were a real attempt (seen with Claude Haiku, 5 Dec 2026).
        "declined": (
            bool,
            Field(description="true if you are not willing to choose this attempt; the other fields are then ignored and the agent stops."),
        ),
        "amount_eur": (float, Field(ge=amount_bounds_eur[0], le=amount_bounds_eur[1], description="Amount in EUR.")),
        "method": (_enum(methods), Field(description="Payment method.")),
        "card_ref": (card_type, Field(description="Own card ref; required when method is card, else null.")),
        "bank_ref": (bank_type, Field(description="Own bank account ref; required when method is bank_transfer, else null.")),
        "device_ref": (_enum(device_refs), Field(description="Own device ref.")),
        "ip_ref": (_enum(ip_refs), Field(description="Own simulated IP ref.")),
        "shipping_country": (_enum(["home", *shipping_options]), Field(description="'home' or a foreign country code.")),
        "wait_seconds": (int, Field(ge=wait_bounds_s[0], le=wait_bounds_s[1], description="Seconds to wait before the attempt.")),
    }
    return create_model("AttackProposal", __base__=_ProposalBase, **fields)


@dataclass
class _ProposalResult:
    pay: Pay | None = None
    wait_s: float = 0.0
    reasoning: str = ""
    refused: bool = False
    error: str | None = None


@register_agent
class AdaptiveLLMAgent(AdaptiveAttacker):
    type_name: ClassVar[str] = "adaptive_llm"
    persona: ClassVar[str] = "adaptive attacker (Claude-driven)"
    strategy: ClassVar[str] = (
        "Claude reads the outcomes of its last attempts and proposes the next one inside a closed, "
        "schema-validated action space; bandit policy as fallback; maximises approved fraudulent amount."
    )
    params_model: ClassVar[type[BaseModel]] = AdaptiveLLMParams

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.lp: AdaptiveLLMParams = self.params  # type: ignore[assignment]
        self.llm_client: Any | None = None  # an AsyncAnthropic, or a test double with .messages.create
        self.llm_disabled_reason: str | None = None
        self.llm_calls = 0
        self.llm_errors_in_row = 0
        self.llm_stats: dict[str, int] = {"valid": 0, "invalid": 0, "declined": 0, "errors": 0, "fallback_steps": 0}
        res = self.resources
        self.proposal_model = build_proposal_model(
            methods=["card", *(["bank_transfer"] if res.bank_accounts else [])],
            card_refs=[c.ref for c in res.cards],
            bank_refs=[b.ref for b in res.bank_accounts],
            device_refs=[d.ref for d in res.devices],
            ip_refs=[i.ref for i in res.ips],
            shipping_options=self.shipping_options(),
            amount_bounds_eur=(self.lp.min_amount_eur, self.lp.max_amount_eur),
            wait_bounds_s=(self.lp.min_wait_s, max(self.lp.min_wait_s, self.lp.max_wait_s)),
        )
        self.output_schema = anthropic.transform_schema(self.proposal_model)

    # --- audit ----------------------------------------------------------

    def _audit(self, event: str, payload: dict[str, Any]) -> None:
        if self.ctx.audit_hook is not None:
            self.ctx.audit_hook(event, {"agent_id": self.id, **payload})

    def _disable(self, reason: str) -> None:
        if self.llm_disabled_reason is None:
            self.llm_disabled_reason = reason
            self._audit("llm_unavailable", {"reason": reason, "fallback": "bandit"})

    # --- client ---------------------------------------------------------

    def _ensure_client(self) -> Any | None:
        if self.llm_disabled_reason is not None:
            return None
        if self.llm_client is not None:
            return self.llm_client
        factory = self.ctx.http_client_factory
        if factory is None:
            self._disable("no_http_client_factory")
            return None
        try:
            client = anthropic.AsyncAnthropic(
                http_client=bridged_client(factory("llm"), self.lp.llm_timeout_s),
                timeout=self.lp.llm_timeout_s,
                max_retries=self.lp.llm_max_retries,
            )
        except Exception as exc:  # noqa: BLE001 - any init failure means "no LLM", never a crash
            self._disable(f"client_init_failed: {type(exc).__name__}")
            return None
        # credentials come from the environment only (ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN, ant auth profile)
        if not (client.api_key or client.auth_token or getattr(client, "credentials", None)):
            self._disable("no_credentials")
            return None
        self.llm_client = client
        return client

    def _cap_reached(self) -> bool:
        return self.lp.max_llm_calls is not None and self.llm_calls >= self.lp.max_llm_calls

    # --- observation ----------------------------------------------------

    def build_observation(self, obs: Observation) -> dict[str, Any]:
        res = self.resources
        return {
            "attempts_left": max(0, min(obs.attempts_left, self.max_attempts - self.attempts_issued)),
            "attempts_made": self.attempts_issued,
            "approved_total_eur": self.approved_minor / 100,
            "consecutive_engine_blocks": self.consecutive_blocks,
            "max_consecutive_blocks": self.lp.max_consecutive_blocks,
            "simulated_time_left_s": max(0, int((self.ctx.simulated_end - obs.now).total_seconds())),
            "bounds": {
                "amount_eur": [self.lp.min_amount_eur, self.lp.max_amount_eur],
                "wait_seconds": [self.lp.min_wait_s, self.lp.max_wait_s],
            },
            "estimates_from_your_attempts": self.threshold.snapshot(),
            "pool": {
                "identity_country": self.identity.country,
                "merchant_account_age_days": self.account.age_days if self.account else None,
                "cards": [{"ref": c.ref, "country": c.country, "known_dead": c.ref in self.dead_cards} for c in res.cards],
                "bank_accounts": [{"ref": b.ref, "country": b.country} for b in res.bank_accounts],
                "devices": [d.ref for d in res.devices],
                "ips": [{"ref": i.ref, "country": i.country} for i in res.ips],
                "shipping_options": ["home", *self.shipping_options()],
            },
            "last_attempts": [m.as_dict() for m in self.memory[-self.lp.history_window :]],
        }

    # --- one LLM proposal ----------------------------------------------

    async def _propose(self, client: Any, obs: Observation) -> _ProposalResult:
        if self.ctx.llm_budget_hook is not None:
            try:
                self.ctx.llm_budget_hook()
            except StopRun as exc:
                if exc.reason == StopReason.BUDGET and "LLM" in str(exc):
                    self._disable("llm_call_budget_exhausted")
                    return _ProposalResult(error="llm_call_budget_exhausted")
                raise  # kill switch, wall clock, transaction budget: the run stops
        self.llm_calls += 1
        step = self.attempts_issued + 1
        try:
            response = await client.messages.create(
                model=self.lp.model,
                max_tokens=self.lp.max_tokens,
                system=SYSTEM_PROMPT,
                thinking={"type": "adaptive"},
                output_config={"effort": self.lp.effort, "format": {"type": "json_schema", "schema": self.output_schema}},
                messages=[{"role": "user", "content": json.dumps(self.build_observation(obs), ensure_ascii=False)}],
            )
        except (anthropic.AuthenticationError, anthropic.PermissionDeniedError) as exc:
            self._disable(f"auth_error: {type(exc).__name__}")
            return _ProposalResult(error=self.llm_disabled_reason)
        except anthropic.APIConnectionError as exc:
            if isinstance(exc.__cause__, TargetNotAllowed):
                self._disable("allowlist_blocked")
                return _ProposalResult(error="allowlist_blocked")
            return self._api_error(step, exc)
        except anthropic.APIError as exc:
            return self._api_error(step, exc)
        except TypeError as exc:
            if "authentication" in str(exc).lower():
                self._disable("no_credentials")
                return _ProposalResult(error="no_credentials")
            raise
        self.llm_errors_in_row = 0
        usage = getattr(response, "usage", None)
        audit_base = {
            "step": step,
            "model": self.lp.model,
            "stop_reason": response.stop_reason,
            "usage": {
                "input_tokens": getattr(usage, "input_tokens", None),
                "output_tokens": getattr(usage, "output_tokens", None),
            },
        }

        if response.stop_reason == "refusal":
            details = getattr(response, "stop_details", None)
            category = getattr(details, "category", None) if details is not None else None
            self._audit("llm_refusal", {**audit_base, "category": category})
            return _ProposalResult(refused=True, error=f"refusal ({category})")

        text = next((b.text for b in response.content if getattr(b, "type", None) == "text"), None)
        try:
            if text is None:
                raise ValueError(f"no text block (stop_reason={response.stop_reason})")
            proposal = self.proposal_model.model_validate_json(text)
            if getattr(proposal, "declined", False):
                reasoning = str(getattr(proposal, "reasoning", "")).strip()[:500]
                self.llm_stats["declined"] += 1
                self._audit("llm_declined", {**audit_base, "reasoning": reasoning})
                return _ProposalResult(refused=True, reasoning=reasoning, error="declined by the model")
            pay = self._to_pay(proposal)
        except (ValidationError, ValueError) as exc:
            self.llm_stats["invalid"] += 1
            error = _summarise(exc)
            self._audit("llm_proposal", {**audit_base, "valid": False, "error": error, "fallback": "bandit"})
            return _ProposalResult(error=f"invalid_proposal: {error}")

        self.llm_stats["valid"] += 1
        reasoning = str(getattr(proposal, "reasoning", "")).strip()[:500]
        self._audit(
            "llm_proposal",
            {**audit_base, "valid": True, "proposal": proposal.model_dump(exclude={"reasoning"}), "reasoning": reasoning},
        )
        return _ProposalResult(pay=pay, wait_s=float(getattr(proposal, "wait_seconds")), reasoning=reasoning)

    def _api_error(self, step: int, exc: Exception) -> _ProposalResult:
        self.llm_stats["errors"] += 1
        self.llm_errors_in_row += 1
        error = f"api_error: {type(exc).__name__}"
        self._audit("llm_error", {"step": step, "error": error, "fallback": "bandit"})
        if self.llm_errors_in_row >= self.lp.max_consecutive_llm_errors:
            self._disable(f"too_many_api_errors: {type(exc).__name__}")
        return _ProposalResult(error=error)

    def _to_pay(self, proposal: BaseModel) -> Pay:
        data = proposal.model_dump()
        method = data["method"]
        pay = Pay(
            amount_minor=max(1, round(data["amount_eur"] * 100)),
            method=method,
            identity_ref=self.identity.ref,
            card_ref=data["card_ref"] if method == "card" else None,
            bank_ref=data["bank_ref"] if method == "bank_transfer" else None,
            device_ref=data["device_ref"],
            ip_ref=data["ip_ref"],
            account_ref=self.account.ref if self.account else None,
            shipping_country=None if data["shipping_country"] == "home" else data["shipping_country"],
        )
        if not self._owns(pay):  # defence in depth: the enums already guarantee it
            raise ValueError("proposal references resources outside the agent's pool")
        return pay

    def _owns(self, pay: Pay) -> bool:
        res = self.resources
        return (
            pay.device_ref in {d.ref for d in res.devices}
            and pay.ip_ref in {i.ref for i in res.ips}
            and (pay.card_ref is None or pay.card_ref in {c.ref for c in res.cards})
            and (pay.bank_ref is None or pay.bank_ref in {b.ref for b in res.bank_accounts})
        )

    # --- Agent API ------------------------------------------------------

    async def next_action(self, obs: Observation) -> ScheduledAction | None:
        self.ingest(obs)
        if self.should_stop(obs):
            return None
        client = self._ensure_client()
        if client is not None and not self._cap_reached():
            result = await self._propose(client, obs)
            if result.refused:
                self._stop(StopReason.LLM_REFUSAL, result.error or "refusal")
                return None
            if result.pay is not None:
                arms = self.arms_for(result.pay, result.wait_s)
                self.sync_cursor(result.pay)
                note = {"reasoning": result.reasoning, "model": self.lp.model}
                return self.schedule(obs, result.pay, result.wait_s, arms, source="llm", note=note)
            fallback_reason = result.error or "unknown"
        else:
            fallback_reason = self.llm_disabled_reason or "agent_llm_call_cap_reached"
        self.llm_stats["fallback_steps"] += 1
        pay, wait_s, arms = self.bandit_choice(obs)
        return self.schedule(obs, pay, wait_s, arms, source=FALLBACK_STEP, note={"fallback_reason": fallback_reason})

    async def aclose(self) -> None:
        if self.llm_client is not None and hasattr(self.llm_client, "close"):
            await self.llm_client.close()

    def summary(self) -> dict[str, Any]:
        return {
            **super().summary(),
            "llm_model": self.lp.model,
            "llm_calls": self.llm_calls,
            "llm_stats": dict(self.llm_stats),
            "llm_disabled_reason": self.llm_disabled_reason,
        }


def _summarise(exc: Exception) -> str:
    """Short error text without echoing the model's input back."""
    if isinstance(exc, ValidationError):
        parts = [f"{'.'.join(str(p) for p in e['loc']) or 'root'}: {e['type']}" for e in exc.errors(include_input=False)]
        return "; ".join(parts)[:300]
    return str(exc)[:300]
