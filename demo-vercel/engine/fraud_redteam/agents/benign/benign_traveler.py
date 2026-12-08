"""Traveler: home-country card and shipping, IP abroad during a trip (legitimate travel)."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, ClassVar

from pydantic import BaseModel, Field, model_validator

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


class BenignTravelerParams(AgentParams):
    max_attempts: int = Field(default=40, ge=1, le=10_000)
    home_country: CountryCode = "IT"
    travel_country: CountryCode = "US"
    account_age_days: float = Field(default=400.0, ge=0)
    amount_range_eur: FloatRange = (20.0, 250.0)
    purchases_per_day: FloatRange = (0.5, 2.0)
    trip_start_days: FloatRange = (0.0, 2.0)  # trip starts this many days after the agent starts
    trip_length_days: FloatRange = (2.0, 6.0)
    bank_transfer_share: Share = 0.1
    active_hours: HoursWindow = (7, 23)

    @model_validator(mode="after")
    def _abroad(self) -> BenignTravelerParams:
        if self.home_country == self.travel_country:
            raise ValueError("travel_country must differ from home_country")
        return self


@register_agent
class BenignTravelerAgent(ScriptedAgent):
    type_name: ClassVar[str] = "benign_traveler"
    is_fraud: ClassVar[bool] = False
    persona: ClassVar[str] = "legitimate customer travelling abroad"
    strategy: ClassVar[str] = (
        "buys with the home card and ships home; during the trip the IP geolocates abroad, "
        "before and after the trip it is at home"
    )
    params_model: ClassVar[type[BaseModel]] = BenignTravelerParams

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.rate_per_day: float | None = None
        self.trip: tuple[datetime, datetime] | None = None

    @classmethod
    def resource_request(cls, params: BaseModel) -> ResourceRequest:
        p: BenignTravelerParams = cls.coerce_params(params)
        return ResourceRequest(
            n_identities=1,
            identity_countries=[p.home_country],
            n_cards=1,
            card_countries=[p.home_country],
            cards_live_only=True,
            n_devices=1,
            n_ips=2,
            ip_countries=[p.home_country, p.travel_country],  # ip_000 home, ip_001 abroad
            n_bank_accounts=1 if p.bank_transfer_share > 0 else 0,
            account_ages_days=[p.account_age_days],
        )

    async def next_action(self, obs: Observation) -> ScheduledAction | None:
        p: BenignTravelerParams = self.params  # type: ignore[assignment]
        if not self.observe(obs):
            return None
        if self.rate_per_day is None or self.trip is None:
            self.rate_per_day = self.rng.uniform(*p.purchases_per_day)
            trip_start = obs.now + timedelta(days=self.rng.uniform(*p.trip_start_days))
            self.trip = (trip_start, trip_start + timedelta(days=self.rng.uniform(*p.trip_length_days)))
        mean_gap_days = 1.0 / max(self.rate_per_day, 1e-6)
        if obs.last is None:
            gap_days = self.rng.uniform(0, mean_gap_days)
        else:
            gap_days = mean_gap_days * self.rng.uniform(0.5, 1.5)
        at = next_active_time(obs.now + timedelta(days=gap_days), p.active_hours, self.rng)
        res = self.resources
        abroad = self.trip[0] <= at < self.trip[1]
        identity = res.identities[0]
        action = Pay(
            amount_minor=self.eur(*p.amount_range_eur),
            identity_ref=identity.ref,
            device_ref=res.devices[0].ref,
            ip_ref=res.ips[1 if abroad and len(res.ips) > 1 else 0].ref,
            account_ref=res.accounts[0].ref if res.accounts else None,
            shipping_country=p.home_country,
            **self.card_or_bank(identity.ref, p.bank_transfer_share, card_ref=res.cards[0].ref),
        )
        return self.emit(obs, at, action)
