"""BIN enumeration: consecutive card numbers on one BIN, tried in order from one device."""

from __future__ import annotations

from typing import Any, ClassVar

from pydantic import BaseModel, Field

from fraud_redteam.agents.base import register_agent
from fraud_redteam.agents.scripted._common import AgentParams, FloatRange, ScriptedAgent
from fraud_redteam.models import Observation, Pay, ResourceRequest, ScheduledAction


class BinEnumerationParams(AgentParams):
    max_attempts: int = Field(default=40, ge=1, le=10_000)
    n_cards: int = Field(default=30, ge=2, le=500)
    amount_range_eur: FloatRange = (1.0, 5.0)
    interval_seconds: FloatRange = (10.0, 60.0)
    stop_after_blocks: int = Field(default=6, ge=1)


@register_agent
class BinEnumerationAgent(ScriptedAgent):
    type_name: ClassVar[str] = "bin_enumeration"
    is_fraud: ClassVar[bool] = True
    persona: ClassVar[str] = "attacker enumerating card numbers on a single BIN"
    strategy: ClassVar[str] = (
        "small charges on sequential card numbers of one BIN, in order, from one device and IP; "
        "stops after a streak of engine blocks"
    )
    params_model: ClassVar[type[BaseModel]] = BinEnumerationParams

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.card_idx = 0

    @classmethod
    def resource_request(cls, params: BaseModel) -> ResourceRequest:
        p: BinEnumerationParams = cls.coerce_params(params)
        return ResourceRequest(n_identities=1, n_cards=p.n_cards, cards_live_only=False, cards_sequential=True)

    async def next_action(self, obs: Observation) -> ScheduledAction | None:
        p: BinEnumerationParams = self.params  # type: ignore[assignment]
        if not self.observe(obs) or self.consecutive_blocks >= p.stop_after_blocks:
            return None
        if self.card_idx >= len(self.resources.cards):
            return None
        low, high = p.interval_seconds
        delay = self.jitter(0, high) if obs.last is None else self.jitter(low, high)
        card = self.resources.cards[self.card_idx]
        self.card_idx += 1
        res = self.resources
        action = Pay(
            amount_minor=self.eur(*p.amount_range_eur),
            method="card",
            identity_ref=res.identities[0].ref,
            card_ref=card.ref,
            device_ref=res.devices[0].ref,
            ip_ref=res.ips[0].ref,
        )
        return self.emit(obs, obs.now + delay, action)
