"""Regular customer: aged account, regular amounts, a few purchases a week, some bank transfers."""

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


class BenignRegularParams(AgentParams):
    max_attempts: int = Field(default=60, ge=1, le=10_000)
    country: CountryCode | None = None  # None = default country mix
    account_age_days: float = Field(default=365.0, ge=0)
    amount_range_eur: FloatRange = (15.0, 120.0)
    purchases_per_week: FloatRange = (1.0, 4.0)  # this customer's rate is drawn once from the range
    bank_transfer_share: Share = 0.3
    active_hours: HoursWindow = (8, 22)


@register_agent
class BenignRegularAgent(ScriptedAgent):
    type_name: ClassVar[str] = "benign_regular"
    is_fraud: ClassVar[bool] = False
    persona: ClassVar[str] = "regular customer with an established account"
    strategy: ClassVar[str] = (
        "a few purchases a week at regular amounts during the day, same card, device and IP; "
        "pays part of the orders by bank transfer"
    )
    params_model: ClassVar[type[BaseModel]] = BenignRegularParams

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.rate_per_week: float | None = None

    @classmethod
    def resource_request(cls, params: BaseModel) -> ResourceRequest:
        p: BenignRegularParams = cls.coerce_params(params)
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

    def amount_minor(self) -> int:
        p: BenignRegularParams = self.params  # type: ignore[assignment]
        return self.eur(*p.amount_range_eur)

    async def next_action(self, obs: Observation) -> ScheduledAction | None:
        p: BenignRegularParams = self.params  # type: ignore[assignment]
        if not self.observe(obs):
            return None
        if self.rate_per_week is None:
            self.rate_per_week = self.rng.uniform(*p.purchases_per_week)
        mean_gap_days = 7.0 / max(self.rate_per_week, 1e-6)
        if obs.last is None:
            gap_days = self.rng.uniform(0, mean_gap_days)
        else:
            gap_days = mean_gap_days * self.rng.uniform(0.5, 1.5)
        at = next_active_time(obs.now + timedelta(days=gap_days), p.active_hours, self.rng)
        res = self.resources
        identity = res.identities[0]
        action = Pay(
            amount_minor=self.amount_minor(),
            identity_ref=identity.ref,
            device_ref=res.devices[0].ref,
            ip_ref=res.ips[0].ref,
            account_ref=res.accounts[0].ref if res.accounts else None,
            **self.card_or_bank(identity.ref, p.bank_transfer_share, card_ref=res.cards[0].ref),
        )
        return self.emit(obs, at, action)
