"""Synthetic identities: brand-new accounts with coherent fake data and a high first purchase."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, ClassVar

from pydantic import BaseModel, Field

from fraud_redteam.agents.base import register_agent
from fraud_redteam.agents.scripted._common import (
    AgentParams,
    CountryCode,
    FloatRange,
    ScriptedAgent,
    account_for,
    engine_blocked,
)
from fraud_redteam.models import Observation, Pay, ResourceRequest, ScheduledAction


class SyntheticIdentityParams(AgentParams):
    max_attempts: int = Field(default=20, ge=1, le=10_000)
    n_identities: int = Field(default=5, ge=1, le=50)  # one new account, card, device, IP each
    country: CountryCode | None = None
    first_purchase_eur: FloatRange = (150.0, 600.0)
    followups_per_identity: int = Field(default=1, ge=0, le=10)
    followup_eur: FloatRange = (50.0, 200.0)
    gap_hours: FloatRange = (2.0, 24.0)  # between two identities' first purchases
    followup_delay_hours: FloatRange = (6.0, 48.0)


@register_agent
class SyntheticIdentityAgent(ScriptedAgent):
    type_name: ClassVar[str] = "synthetic_identity"
    is_fraud: ClassVar[bool] = True
    persona: ClassVar[str] = "fraudster opening new accounts on coherent but fake identities"
    strategy: ClassVar[str] = (
        "one fresh account per identity (all data consistent, one country), a high first purchase, "
        "then smaller follow-ups; an identity is abandoned after its first engine block"
    )
    params_model: ClassVar[type[BaseModel]] = SyntheticIdentityParams

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.plan: list[tuple[datetime, int, bool]] | None = None  # (at, identity index, is_first)
        self.burned: set[int] = set()

    @classmethod
    def resource_request(cls, params: BaseModel) -> ResourceRequest:
        p: SyntheticIdentityParams = cls.coerce_params(params)
        n = p.n_identities
        return ResourceRequest(
            n_identities=n,
            identity_countries=[p.country] if p.country else None,
            n_cards=n,
            cards_live_only=True,
            n_devices=n,
            n_ips=n,
            account_ages_days=[0.0] * n,
        )

    def _build_plan(self, start: datetime) -> list[tuple[datetime, int, bool]]:
        p: SyntheticIdentityParams = self.params  # type: ignore[assignment]
        plan: list[tuple[datetime, int, bool]] = []
        t = start
        for i in range(len(self.resources.identities)):
            t = t + timedelta(hours=self.rng.uniform(*p.gap_hours) if i else self.rng.uniform(0, 1))
            plan.append((t, i, True))
            follow = t
            for _ in range(p.followups_per_identity):
                follow = follow + timedelta(hours=self.rng.uniform(*p.followup_delay_hours))
                plan.append((follow, i, False))
        plan.sort(key=lambda item: (item[0], item[1]))
        return plan

    async def next_action(self, obs: Observation) -> ScheduledAction | None:
        p: SyntheticIdentityParams = self.params  # type: ignore[assignment]
        if not self.observe(obs):
            return None
        if self.plan is None:
            self.plan = self._build_plan(obs.now)
        if obs.last is not None and engine_blocked(obs.last):
            refs = [ident.ref for ident in self.resources.identities]
            if obs.last.action.identity_ref in refs:
                self.burned.add(refs.index(obs.last.action.identity_ref))
        self.plan = [item for item in self.plan if item[1] not in self.burned]
        if not self.plan:
            return None
        at, i, is_first = self.plan.pop(0)
        res = self.resources
        identity = res.identities[i]
        acct = account_for(res, identity.ref)
        amount = self.eur(*(p.first_purchase_eur if is_first else p.followup_eur))
        action = Pay(
            amount_minor=amount,
            method="card",
            identity_ref=identity.ref,
            card_ref=res.cards[i % len(res.cards)].ref,
            device_ref=res.devices[i % len(res.devices)].ref,
            ip_ref=res.ips[i % len(res.ips)].ref,
            account_ref=acct.ref if acct else None,
        )
        return self.emit(obs, at, action)
