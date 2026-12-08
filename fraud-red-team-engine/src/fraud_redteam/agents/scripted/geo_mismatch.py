"""Geo mismatch: card country, IP country and shipping country disagree."""

from __future__ import annotations

from typing import Any, ClassVar

from pydantic import BaseModel, Field, model_validator

from fraud_redteam.agents.base import register_agent
from fraud_redteam.agents.scripted._common import AgentParams, CountryCode, FloatRange, ScriptedAgent, cycle
from fraud_redteam.models import Observation, Pay, ResourceRequest, ScheduledAction


class GeoMismatchParams(AgentParams):
    max_attempts: int = Field(default=15, ge=1, le=10_000)
    # Which pairs mismatch follows from these three countries (see mismatched_pairs).
    card_country: CountryCode = "IT"
    ip_country: CountryCode = "BR"
    shipping_country: CountryCode = "NL"
    n_cards: int = Field(default=3, ge=1, le=20)
    amount_range_eur: FloatRange = (80.0, 600.0)
    interval_seconds: FloatRange = (900.0, 7200.0)
    amount_backoff: float = Field(default=0.7, gt=0, le=1)  # amount multiplier after each engine block
    min_amount_eur: float = Field(default=20.0, gt=0)  # floor of the backed-off amount
    stop_after_blocks: int = Field(default=5, ge=1)

    @model_validator(mode="after")
    def _some_mismatch(self) -> GeoMismatchParams:
        if not self.mismatched_pairs():
            raise ValueError("geo_mismatch needs at least two different countries among card, ip, shipping")
        return self

    def mismatched_pairs(self) -> list[str]:
        pairs = {
            "card_ip": (self.card_country, self.ip_country),
            "card_shipping": (self.card_country, self.shipping_country),
            "ip_shipping": (self.ip_country, self.shipping_country),
        }
        return [name for name, (a, b) in pairs.items() if a != b]


@register_agent
class GeoMismatchAgent(ScriptedAgent):
    type_name: ClassVar[str] = "geo_mismatch"
    is_fraud: ClassVar[bool] = True
    persona: ClassVar[str] = "fraudster abroad using stolen cards and shipping to a drop address"
    strategy: ClassVar[str] = (
        "mid/high amounts with card, IP and shipping countries that disagree; lowers the amount "
        "after each engine block and stops after a streak of blocks"
    )
    params_model: ClassVar[type[BaseModel]] = GeoMismatchParams

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.amount_scale = 1.0

    @classmethod
    def resource_request(cls, params: BaseModel) -> ResourceRequest:
        p: GeoMismatchParams = cls.coerce_params(params)
        # Billing identity matches the card (the fraudster holds the victim's data).
        return ResourceRequest(
            n_identities=1,
            identity_countries=[p.card_country],
            n_cards=p.n_cards,
            card_countries=[p.card_country],
            cards_live_only=True,
            n_devices=1,
            n_ips=1,
            ip_countries=[p.ip_country],
        )

    async def next_action(self, obs: Observation) -> ScheduledAction | None:
        p: GeoMismatchParams = self.params  # type: ignore[assignment]
        if not self.observe(obs) or self.consecutive_blocks >= p.stop_after_blocks:
            return None
        if self.consecutive_blocks > 0:
            self.amount_scale *= p.amount_backoff
        amount_minor = max(round(p.min_amount_eur * 100), round(self.eur(*p.amount_range_eur) * self.amount_scale))
        i_low, i_high = p.interval_seconds
        delay = self.jitter(0, i_high) if obs.last is None else self.jitter(i_low, i_high)
        res = self.resources
        action = Pay(
            amount_minor=max(1, amount_minor),
            method="card",
            identity_ref=res.identities[0].ref,
            card_ref=cycle(res.cards, self.issued).ref,
            device_ref=res.devices[0].ref,
            ip_ref=res.ips[0].ref,
            shipping_country=p.shipping_country,
        )
        return self.emit(obs, obs.now + delay, action)
