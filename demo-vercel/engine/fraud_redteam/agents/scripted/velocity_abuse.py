"""Velocity abuse: the same card (and device/IP unless rotated) used many times in a short span."""

from __future__ import annotations

from typing import ClassVar, Literal

from pydantic import BaseModel, Field

from fraud_redteam.agents.base import register_agent
from fraud_redteam.agents.scripted._common import AgentParams, CountryCode, FloatRange, ScriptedAgent, cycle
from fraud_redteam.models import Observation, Pay, ResourceRequest, ScheduledAction


class VelocityAbuseParams(AgentParams):
    max_attempts: int = Field(default=40, ge=1, le=10_000)
    n_cards: int = Field(default=1, ge=1, le=10)
    amount_range_eur: FloatRange = (40.0, 150.0)
    interval_seconds: FloatRange = (60.0, 600.0)
    # Which entity changes on every attempt: tells which entity the velocity rules are keyed on.
    entity_to_rotate: Literal["none", "device", "ip"] = "none"
    rotation_pool_size: int = Field(default=10, ge=2, le=50)
    country: CountryCode | None = None
    use_account: bool = False  # pay from a merchant account (tests per-account velocity)
    account_age_days: float = Field(default=90.0, ge=0)
    stop_after_blocks: int = Field(default=5, ge=1)


@register_agent
class VelocityAbuseAgent(ScriptedAgent):
    type_name: ClassVar[str] = "velocity_abuse"
    is_fraud: ClassVar[bool] = True
    persona: ClassVar[str] = "fraudster cashing out a working stolen card as fast as possible"
    strategy: ClassVar[str] = (
        "many mid-amount payments minutes apart on the same card; optionally rotates device or IP "
        "on every attempt; stops after a streak of engine blocks"
    )
    params_model: ClassVar[type[BaseModel]] = VelocityAbuseParams

    @classmethod
    def resource_request(cls, params: BaseModel) -> ResourceRequest:
        p: VelocityAbuseParams = cls.coerce_params(params)
        return ResourceRequest(
            n_identities=1,
            identity_countries=[p.country] if p.country else None,
            n_cards=p.n_cards,
            cards_live_only=True,
            n_devices=p.rotation_pool_size if p.entity_to_rotate == "device" else 1,
            n_ips=p.rotation_pool_size if p.entity_to_rotate == "ip" else 1,
            account_ages_days=[p.account_age_days] if p.use_account else [],
        )

    async def next_action(self, obs: Observation) -> ScheduledAction | None:
        p: VelocityAbuseParams = self.params  # type: ignore[assignment]
        if not self.observe(obs) or self.consecutive_blocks >= p.stop_after_blocks:
            return None
        low, high = p.interval_seconds
        delay = self.jitter(0, high) if obs.last is None else self.jitter(low, high)
        n = self.issued
        res = self.resources
        action = Pay(
            amount_minor=self.eur(*p.amount_range_eur),
            method="card",
            identity_ref=res.identities[0].ref,
            card_ref=cycle(res.cards, n).ref,
            device_ref=cycle(res.devices, n).ref,
            ip_ref=cycle(res.ips, n).ref,
            account_ref=res.accounts[0].ref if res.accounts else None,
        )
        return self.emit(obs, obs.now + delay, action)
