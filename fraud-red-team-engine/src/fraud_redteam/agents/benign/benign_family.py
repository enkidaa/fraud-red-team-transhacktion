"""Family: several members, each with their own card, buying from the same home device and IP."""

from __future__ import annotations

from datetime import timedelta
from typing import Any, ClassVar

from pydantic import BaseModel, Field

from fraud_redteam.agents.base import register_agent
from fraud_redteam.agents.scripted._common import (
    AgentParams,
    CountryCode,
    FloatRange,
    HoursWindow,
    ScriptedAgent,
    Share,
    next_active_time,
)
from fraud_redteam.models import Observation, Pay, ResourceRequest, ScheduledAction


class BenignFamilyParams(AgentParams):
    max_attempts: int = Field(default=60, ge=1, le=10_000)
    members: int = Field(default=3, ge=2, le=6)  # one identity and one card each
    country: CountryCode = "IT"
    account_age_days: float = Field(default=500.0, ge=0)
    amount_range_eur: FloatRange = (10.0, 150.0)
    purchases_per_week: FloatRange = (3.0, 7.0)  # for the whole household
    bank_transfer_share: Share = 0.2
    active_hours: HoursWindow = (8, 23)


@register_agent
class BenignFamilyAgent(ScriptedAgent):
    type_name: ClassVar[str] = "benign_family"
    is_fraud: ClassVar[bool] = False
    persona: ClassVar[str] = "household sharing one computer and one shop account"
    strategy: ClassVar[str] = (
        "each member pays with their own card from the same device, IP and shared account; "
        "several distinct cards per device are normal here"
    )
    params_model: ClassVar[type[BaseModel]] = BenignFamilyParams

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.rate_per_week: float | None = None

    @classmethod
    def resource_request(cls, params: BaseModel) -> ResourceRequest:
        p: BenignFamilyParams = cls.coerce_params(params)
        return ResourceRequest(
            n_identities=p.members,
            identity_countries=[p.country],
            n_cards=p.members,
            cards_live_only=True,
            n_devices=1,
            n_ips=1,
            n_bank_accounts=1 if p.bank_transfer_share > 0 else 0,  # held by the first member
            account_ages_days=[p.account_age_days],  # one shared household account
        )

    async def next_action(self, obs: Observation) -> ScheduledAction | None:
        p: BenignFamilyParams = self.params  # type: ignore[assignment]
        if not self.observe(obs):
            return None
        if self.rate_per_week is None:
            self.rate_per_week = self.rng.uniform(*p.purchases_per_week)
        mean_gap_days = 7.0 / max(self.rate_per_week, 1e-6)
        gap_days = self.rng.uniform(0, mean_gap_days) if obs.last is None else mean_gap_days * self.rng.uniform(0.5, 1.5)
        at = next_active_time(obs.now + timedelta(days=gap_days), p.active_hours, self.rng)
        res = self.resources
        i = self.rng.randrange(len(res.identities))
        identity = res.identities[i]
        action = Pay(
            amount_minor=self.eur(*p.amount_range_eur),
            identity_ref=identity.ref,
            device_ref=res.devices[0].ref,
            ip_ref=res.ips[0].ref,
            account_ref=res.accounts[0].ref if res.accounts else None,
            **self.card_or_bank(identity.ref, p.bank_transfer_share, card_ref=res.cards[i % len(res.cards)].ref),
        )
        return self.emit(obs, at, action)
