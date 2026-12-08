"""New customer: account created in the last days, first purchase of a sizeable amount."""

from __future__ import annotations

from datetime import timedelta
from typing import ClassVar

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


class BenignNewCustomerParams(AgentParams):
    max_attempts: int = Field(default=10, ge=1, le=10_000)
    country: CountryCode | None = None
    account_age_days: float = Field(default=0.0, ge=0, le=30)  # age of the account at simulated start
    first_purchase_eur: FloatRange = (40.0, 300.0)
    first_purchase_delay_hours: FloatRange = (0.1, 6.0)
    followup_purchases: int = Field(default=1, ge=0, le=20)
    followup_eur: FloatRange = (15.0, 100.0)
    followup_gap_days: FloatRange = (1.0, 4.0)
    bank_transfer_share: Share = 0.15
    active_hours: HoursWindow = (8, 22)


@register_agent
class BenignNewCustomerAgent(ScriptedAgent):
    type_name: ClassVar[str] = "benign_new_customer"
    is_fraud: ClassVar[bool] = False
    persona: ClassVar[str] = "new customer who just signed up"
    strategy: ClassVar[str] = (
        "first purchase of a sizeable amount within hours of signing up, then a few ordinary "
        "purchases days apart; consistent country, card, device and IP"
    )
    params_model: ClassVar[type[BaseModel]] = BenignNewCustomerParams

    @classmethod
    def resource_request(cls, params: BaseModel) -> ResourceRequest:
        p: BenignNewCustomerParams = cls.coerce_params(params)
        return ResourceRequest(
            n_identities=1,
            identity_countries=[p.country] if p.country else None,
            n_cards=1,
            cards_live_only=True,
            n_devices=1,
            n_ips=1,
            n_bank_accounts=1 if p.bank_transfer_share > 0 else 0,
            account_ages_days=[p.account_age_days],
        )

    async def next_action(self, obs: Observation) -> ScheduledAction | None:
        p: BenignNewCustomerParams = self.params  # type: ignore[assignment]
        if not self.observe(obs) or self.issued > p.followup_purchases:
            return None
        first = self.issued == 0
        if first:
            at = obs.now + timedelta(hours=self.rng.uniform(*p.first_purchase_delay_hours))
            amount = self.eur(*p.first_purchase_eur)
        else:
            at = next_active_time(obs.now + timedelta(days=self.rng.uniform(*p.followup_gap_days)), p.active_hours, self.rng)
            amount = self.eur(*p.followup_eur)
        res = self.resources
        identity = res.identities[0]
        action = Pay(
            amount_minor=amount,
            identity_ref=identity.ref,
            device_ref=res.devices[0].ref,
            ip_ref=res.ips[0].ref,
            account_ref=res.accounts[0].ref if res.accounts else None,
            **self.card_or_bank(identity.ref, p.bank_transfer_share, card_ref=res.cards[0].ref),
        )
        return self.emit(obs, at, action)
