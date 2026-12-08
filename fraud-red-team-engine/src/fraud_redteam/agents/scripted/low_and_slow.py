"""Low-and-slow: small amounts spread over days and many identities, always under thresholds."""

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
    Share,
    ScriptedAgent,
    account_for,
    engine_blocked,
    next_active_time,
    spread,
)
from fraud_redteam.models import Observation, Pay, ResourceRequest, ScheduledAction


class LowAndSlowParams(AgentParams):
    max_attempts: int = Field(default=60, ge=1, le=10_000)
    n_identities: int = Field(default=8, ge=1, le=50)  # each with its own card, device and IP
    n_bank_accounts: int = Field(default=4, ge=0, le=50)  # bank_i belongs to identity i
    country: CountryCode | None = None
    amount_range_eur: FloatRange = (8.0, 40.0)
    interval_hours: FloatRange = (3.0, 16.0)  # between two attempts of the whole ring
    bank_transfer_share: Share = 0.4
    use_accounts: bool = True  # aged mule accounts at the merchant
    account_age_days_range: FloatRange = (20.0, 200.0)
    active_hours: HoursWindow = (8, 22)


@register_agent
class LowAndSlowAgent(ScriptedAgent):
    type_name: ClassVar[str] = "low_and_slow"
    is_fraud: ClassVar[bool] = True
    persona: ClassVar[str] = "fraud ring spreading small payments over many mule identities"
    strategy: ClassVar[str] = (
        "small card and bank-transfer payments hours apart, rotating identities with their own "
        "card, device, IP and aged account; an identity is retired after its first engine block"
    )
    params_model: ClassVar[type[BaseModel]] = LowAndSlowParams

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.retired: set[str] = set()

    @classmethod
    def resource_request(cls, params: BaseModel) -> ResourceRequest:
        p: LowAndSlowParams = cls.coerce_params(params)
        n = p.n_identities
        return ResourceRequest(
            n_identities=n,
            identity_countries=[p.country] if p.country else None,
            n_cards=n,
            cards_live_only=True,
            n_devices=n,
            n_ips=n,
            n_bank_accounts=min(p.n_bank_accounts, n),
            account_ages_days=spread(*p.account_age_days_range, n) if p.use_accounts else [],
        )

    async def next_action(self, obs: Observation) -> ScheduledAction | None:
        p: LowAndSlowParams = self.params  # type: ignore[assignment]
        if not self.observe(obs):
            return None
        if obs.last is not None and engine_blocked(obs.last):
            self.retired.add(obs.last.action.identity_ref)
        res = self.resources
        active = [i for i, ident in enumerate(res.identities) if ident.ref not in self.retired]
        if not active:
            return None
        i = self.rng.choice(active)
        identity = res.identities[i]
        low, high = p.interval_hours
        gap_h = self.rng.uniform(0, high) if obs.last is None else self.rng.uniform(low, high)
        at = next_active_time(obs.now + timedelta(hours=gap_h), p.active_hours, self.rng)
        acct = account_for(res, identity.ref)
        action = Pay(
            amount_minor=self.eur(*p.amount_range_eur),
            identity_ref=identity.ref,
            device_ref=res.devices[i % len(res.devices)].ref,
            ip_ref=res.ips[i % len(res.ips)].ref,
            account_ref=acct.ref if acct else None,
            **self.card_or_bank(identity.ref, p.bank_transfer_share, card_ref=res.cards[i % len(res.cards)].ref),
        )
        return self.emit(obs, at, action)
