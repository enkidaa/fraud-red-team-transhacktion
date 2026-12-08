"""Legitimate AI shopping agent: buys for its user within a signed mandate.

It declares itself (actor="ai_agent"), runs in a cloud region (its IP country differs from the
user's card country), submits the checkout in a few seconds, and shops more often than a person.
It cannot complete a 3DS challenge by itself: it has to reach its user, who often does not answer
in time, so a challenge usually means a lost legitimate sale.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any, ClassVar

from pydantic import BaseModel, Field

from fraud_redteam.agentic import sign_mandate
from fraud_redteam.agents.base import register_agent
from fraud_redteam.agents.scripted._common import AgentParams, CountryCode, FloatRange, ScriptedAgent, Share
from fraud_redteam.models import Mandate, Observation, Pay, ResourceRequest, ScheduledAction


class BenignAIShopperParams(AgentParams):
    max_attempts: int = Field(default=60, ge=1, le=10_000)
    country: CountryCode | None = None  # the user's country (and card country)
    cloud_country: CountryCode = "US"  # where the agent runs
    account_age_days: float = Field(default=365.0, ge=0)
    mandate_max_eur: float = Field(default=150.0, gt=0)  # per payment, signed by the user
    amount_range_eur: FloatRange = (10.0, 120.0)  # always within the mandate
    purchases_per_week: FloatRange = (5.0, 14.0)
    session_seconds: FloatRange = (1.0, 6.0)
    three_ds_pass_probability: Share = 0.3  # the user must answer the challenge in time
    # Optional mandate scope: the agent then buys only from these sellers, within the daily cap.
    allowed_merchants: list[str] | None = None
    daily_cap_eur: float | None = Field(default=None, gt=0)


@register_agent
class BenignAIShopperAgent(ScriptedAgent):
    type_name: ClassVar[str] = "benign_ai_shopper"
    is_fraud: ClassVar[bool] = False
    persona: ClassVar[str] = "AI shopping agent buying for its user within a signed mandate"
    strategy: ClassVar[str] = (
        "declares itself as an AI agent, presents a signed mandate, pays from a cloud IP in a few "
        "seconds, several times a week, always within the mandate's limit"
    )
    params_model: ClassVar[type[BaseModel]] = BenignAIShopperParams

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.rate_per_week: float | None = None
        self.mandate: Mandate | None = None

    @classmethod
    def resource_request(cls, params: BaseModel) -> ResourceRequest:
        p: BenignAIShopperParams = cls.coerce_params(params)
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
        p: BenignAIShopperParams = self.params  # type: ignore[assignment]
        if not self.observe(obs):
            return None
        if self.mandate is None:
            self.mandate = sign_mandate(
                f"agent:{self.id}", p.mandate_max_eur, daily_cap_eur=p.daily_cap_eur,
                allowed_merchants=tuple(p.allowed_merchants) if p.allowed_merchants else None,
            )
        if self.rate_per_week is None:
            self.rate_per_week = self.rng.uniform(*p.purchases_per_week)
        mean_gap_h = 7 * 24 / max(self.rate_per_week, 1e-6)
        gap_h = self.rng.uniform(0, mean_gap_h) if obs.last is None else mean_gap_h * self.rng.uniform(0.5, 1.5)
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
            mandate=self.mandate,
            # drawn only when a scope is configured: unscoped scenarios keep their random draws
            merchant_id=self.rng.choice(p.allowed_merchants) if p.allowed_merchants else None,
        )
        return self.emit(obs, obs.now + timedelta(hours=gap_h), action)
