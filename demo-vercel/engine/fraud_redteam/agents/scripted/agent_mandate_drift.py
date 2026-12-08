"""Mandate drift: an AI agent that never breaks its per-payment limit but leaves its mandate.

Each payment is below the per-payment limit and the signature is genuine, so a rule that only
checks those two things trusts it. The agent pays sellers outside the mandate's allowed list
(for example gift-card resellers) and makes many small payments in a day, well above the
mandate's daily cap.
"""

from __future__ import annotations

from datetime import timedelta
from typing import ClassVar

from pydantic import BaseModel, Field

from fraud_redteam.agentic import sign_mandate
from fraud_redteam.agents.base import register_agent
from fraud_redteam.agents.scripted._common import AgentParams, CountryCode, FloatRange, ScriptedAgent, Share
from fraud_redteam.agents.scripted.agent_prompt_injection import DEFAULT_ALLOWED
from fraud_redteam.models import Observation, Pay, ResourceRequest, ScheduledAction


class AgentMandateDriftParams(AgentParams):
    max_attempts: int = Field(default=12, ge=1, le=10_000)
    country: CountryCode | None = None
    cloud_country: CountryCode = "US"
    account_age_days: float = Field(default=300.0, ge=0)
    mandate_max_eur: float = Field(default=150.0, gt=0)
    daily_cap_eur: float = Field(default=300.0, gt=0)
    allowed_merchants: list[str] = Field(default_factory=lambda: list(DEFAULT_ALLOWED))
    drift_merchants: list[str] = Field(default_factory=lambda: ["gift-cards:card-reseller", "crypto:coin-voucher"])
    out_of_scope_share: Share = 0.5  # share of payments to sellers outside the mandate
    amount_range_eur: FloatRange = (50.0, 140.0)  # always under the per-payment limit
    interval_minutes: FloatRange = (20.0, 60.0)  # many payments a day: the daily cap is exceeded
    session_seconds: FloatRange = (1.0, 6.0)
    max_consecutive_blocks: int = Field(default=3, ge=1)


@register_agent
class AgentMandateDrift(ScriptedAgent):
    type_name: ClassVar[str] = "agent_mandate_drift"
    is_fraud: ClassVar[bool] = True
    persona: ClassVar[str] = "AI agent staying under its per-payment limit while leaving its mandate"
    strategy: ClassVar[str] = (
        "genuine mandate, every payment under the per-payment limit, but sellers outside the allowed "
        "list and many payments a day above the daily cap"
    )
    params_model: ClassVar[type[BaseModel]] = AgentMandateDriftParams

    @classmethod
    def resource_request(cls, params: BaseModel) -> ResourceRequest:
        p: AgentMandateDriftParams = cls.coerce_params(params)
        return ResourceRequest(
            n_identities=1,
            identity_countries=[p.country] if p.country else None,
            n_cards=1,
            cards_live_only=True,
            n_devices=1,
            n_ips=1,
            ip_countries=[p.cloud_country],
            account_ages_days=[p.account_age_days],
        )

    async def next_action(self, obs: Observation) -> ScheduledAction | None:
        p: AgentMandateDriftParams = self.params  # type: ignore[assignment]
        if not self.observe(obs) or self.consecutive_blocks >= p.max_consecutive_blocks:
            return None
        mandate = sign_mandate(
            f"agent:{self.id}", p.mandate_max_eur, daily_cap_eur=p.daily_cap_eur,
            allowed_merchants=tuple(p.allowed_merchants),
        )
        pool = p.drift_merchants if self.rng.random() < p.out_of_scope_share else p.allowed_merchants
        res = self.resources
        action = Pay(
            amount_minor=self.eur(*p.amount_range_eur),
            identity_ref=res.identities[0].ref,
            method="card",
            card_ref=res.cards[0].ref,
            device_ref=res.devices[0].ref,
            ip_ref=res.ips[0].ref,
            account_ref=res.accounts[0].ref if res.accounts else None,
            actor="ai_agent",
            session_seconds=self.rng.uniform(*p.session_seconds),
            mandate=mandate,
            merchant_id=self.rng.choice(pool),
        )
        return self.emit(obs, obs.now + timedelta(minutes=self.rng.uniform(*p.interval_minutes)), action)
