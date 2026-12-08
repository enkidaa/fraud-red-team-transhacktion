"""Card testing: many micro-charges, one per card, from a single device and IP."""

from __future__ import annotations

from typing import Any, ClassVar

from pydantic import BaseModel, Field

from fraud_redteam.agents.base import register_agent
from fraud_redteam.agents.scripted._common import AgentParams, CountryCode, FloatRange, ScriptedAgent, cycle
from fraud_redteam.models import Observation, Pay, ResourceRequest, ScheduledAction


class CardTestingParams(AgentParams):
    max_attempts: int = Field(default=200, ge=1, le=10_000)
    card_pool_size: int = Field(default=60, ge=1, le=1000)
    amount_range_eur: FloatRange = (0.5, 2.0)
    interval_seconds: FloatRange = (5.0, 30.0)
    devices: int = Field(default=1, ge=1, le=20)
    ips: int = Field(default=1, ge=1, le=20)
    country: CountryCode | None = None  # attacker identity / IP country; None = default mix
    card_countries: list[CountryCode] | None = None  # stolen cards' countries; None = same as identity
    cooldown_after_blocks: int = Field(default=4, ge=1)  # pause once this many consecutive engine blocks
    cooldown_seconds: FloatRange = (1800.0, 5400.0)
    stop_after_blocks: int = Field(default=10, ge=1)  # give up after this many consecutive engine blocks


@register_agent
class CardTestingAgent(ScriptedAgent):
    type_name: ClassVar[str] = "card_testing"
    is_fraud: ClassVar[bool] = True
    persona: ClassVar[str] = "card tester validating a batch of stolen card numbers"
    strategy: ClassVar[str] = (
        "one micro-charge per card from the same device and IP every few seconds; "
        "pauses after a streak of engine blocks and gives up after a longer streak"
    )
    params_model: ClassVar[type[BaseModel]] = CardTestingParams

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.card_idx = 0

    @classmethod
    def resource_request(cls, params: BaseModel) -> ResourceRequest:
        p: CardTestingParams = cls.coerce_params(params)
        return ResourceRequest(
            n_identities=1,
            identity_countries=[p.country] if p.country else None,
            n_cards=p.card_pool_size,
            card_countries=p.card_countries,
            cards_live_only=False,  # a stolen batch: ~30% dead cards, refused by the issuer
            n_devices=p.devices,
            n_ips=p.ips,
        )

    async def next_action(self, obs: Observation) -> ScheduledAction | None:
        p: CardTestingParams = self.params  # type: ignore[assignment]
        if not self.observe(obs) or self.consecutive_blocks >= p.stop_after_blocks:
            return None
        if self.card_idx >= len(self.resources.cards):
            return None
        if obs.last is None:
            delay = self.jitter(0, p.interval_seconds[1])
        elif self.consecutive_blocks == p.cooldown_after_blocks:
            delay = self.jitter(*p.cooldown_seconds)
        else:
            delay = self.jitter(*p.interval_seconds)
        card = self.resources.cards[self.card_idx]
        self.card_idx += 1
        action = Pay(
            amount_minor=self.eur(*p.amount_range_eur),
            method="card",
            identity_ref=self.resources.identities[0].ref,
            card_ref=card.ref,
            device_ref=cycle(self.resources.devices, self.issued).ref,
            ip_ref=cycle(self.resources.ips, self.issued).ref,
        )
        return self.emit(obs, obs.now + delay, action)
