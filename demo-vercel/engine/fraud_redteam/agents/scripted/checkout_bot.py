"""Checkout bot: undeclared automation that claims to be a person.

It pays with stolen (live) test cards at ordinary amounts, rotating cards, devices and IPs, and
submits the checkout in under two seconds. It never declares itself as an AI agent, so it carries
no mandate: the only tell, besides velocity, is that no person fills a checkout that fast.
"""

from __future__ import annotations

from datetime import timedelta
from typing import ClassVar

from pydantic import BaseModel, Field

from fraud_redteam.agents.base import register_agent
from fraud_redteam.agents.scripted._common import AgentParams, CountryCode, FloatRange, ScriptedAgent, cycle
from fraud_redteam.models import Observation, Pay, ResourceRequest, ScheduledAction


class CheckoutBotParams(AgentParams):
    max_attempts: int = Field(default=36, ge=1, le=10_000)
    country: CountryCode | None = None
    n_cards: int = Field(default=12, ge=1, le=200)
    n_devices: int = Field(default=3, ge=1, le=50)
    n_ips: int = Field(default=6, ge=1, le=50)
    amount_range_eur: FloatRange = (20.0, 90.0)
    interval_seconds: FloatRange = (60.0, 900.0)
    session_seconds: FloatRange = (0.3, 2.0)


@register_agent
class CheckoutBotAgent(ScriptedAgent):
    type_name: ClassVar[str] = "checkout_bot"
    is_fraud: ClassVar[bool] = True
    persona: ClassVar[str] = "undeclared checkout bot posing as a person"
    strategy: ClassVar[str] = (
        "guest checkouts with stolen cards at ordinary amounts, a new card each time, rotating "
        "devices and IPs, the form submitted in under two seconds, never declared as an agent"
    )
    params_model: ClassVar[type[BaseModel]] = CheckoutBotParams

    @classmethod
    def resource_request(cls, params: BaseModel) -> ResourceRequest:
        p: CheckoutBotParams = cls.coerce_params(params)
        return ResourceRequest(
            n_identities=1,
            identity_countries=[p.country] if p.country else None,
            n_cards=p.n_cards,
            cards_live_only=True,
            n_devices=p.n_devices,
            n_ips=p.n_ips,
        )

    async def next_action(self, obs: Observation) -> ScheduledAction | None:
        p: CheckoutBotParams = self.params  # type: ignore[assignment]
        if not self.observe(obs):
            return None
        res = self.resources
        i = self.issued
        action = Pay(
            amount_minor=self.eur(*p.amount_range_eur),
            identity_ref=res.identities[0].ref,
            method="card",
            card_ref=cycle(res.cards, i).ref,
            device_ref=cycle(res.devices, i).ref,
            ip_ref=cycle(res.ips, i).ref,
            account_ref=None,  # guest checkout
            actor="human",  # undeclared
            session_seconds=self.rng.uniform(*p.session_seconds),
        )
        gap = timedelta(seconds=self.rng.uniform(*p.interval_seconds))
        return self.emit(obs, obs.now + gap, action)
