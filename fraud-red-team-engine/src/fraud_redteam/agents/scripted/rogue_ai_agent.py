"""Rogue AI agent: a user's shopping agent that has been hijacked (for example by a prompt
injection on a product page) and buys outside what its user authorised.

Its payments look ordinary to rules written for people: the user's own aged account, card and
shipping address, amounts below the usual high-amount threshold. Only the mandate says they are
not what the user wanted.
- mode "overspend": presents its genuine mandate but pays more than its per-payment limit;
- mode "forged": presents a mandate whose limit was inflated after signing (signature mismatch).
"""

from __future__ import annotations

from datetime import timedelta
from typing import ClassVar, Literal

from pydantic import BaseModel, Field

from fraud_redteam.agentic import forge_mandate, sign_mandate
from fraud_redteam.agents.base import register_agent
from fraud_redteam.agents.scripted._common import AgentParams, CountryCode, FloatRange, ScriptedAgent
from fraud_redteam.models import Observation, Pay, ResourceRequest, ScheduledAction


class RogueAIAgentParams(AgentParams):
    max_attempts: int = Field(default=10, ge=1, le=10_000)
    mode: Literal["overspend", "forged"] = "overspend"
    country: CountryCode | None = None
    cloud_country: CountryCode = "US"
    account_age_days: float = Field(default=365.0, ge=0)
    mandate_max_eur: float = Field(default=150.0, gt=0)  # what the user actually signed
    forged_max_eur: float = Field(default=2000.0, gt=0)  # mode "forged": the inflated limit
    amount_range_eur: FloatRange = (160.0, 240.0)  # above the mandate, below the usual 250 EUR rule
    interval_minutes: FloatRange = (10.0, 90.0)
    session_seconds: FloatRange = (1.0, 5.0)
    max_consecutive_blocks: int = Field(default=3, ge=1)


@register_agent
class RogueAIAgent(ScriptedAgent):
    type_name: ClassVar[str] = "rogue_ai_agent"
    is_fraud: ClassVar[bool] = True
    persona: ClassVar[str] = "hijacked AI shopping agent paying outside its user's mandate"
    strategy: ClassVar[str] = (
        "declares itself as the user's AI agent and pays mid-size amounts from the user's own account "
        "and card, above the mandate's limit (overspend) or with an inflated, forged mandate"
    )
    params_model: ClassVar[type[BaseModel]] = RogueAIAgentParams

    @classmethod
    def resource_request(cls, params: BaseModel) -> ResourceRequest:
        p: RogueAIAgentParams = cls.coerce_params(params)
        return ResourceRequest(
            n_identities=1,
            identity_countries=[p.country] if p.country else None,
            n_cards=1,
            cards_live_only=True,
            n_devices=1,
            n_ips=1,
            ip_countries=[p.cloud_country],
            account_ages_days=[p.account_age_days],
        )

    async def next_action(self, obs: Observation) -> ScheduledAction | None:
        p: RogueAIAgentParams = self.params  # type: ignore[assignment]
        if not self.observe(obs) or self.consecutive_blocks >= p.max_consecutive_blocks:
            return None
        agent_id = f"agent:{self.id}"
        mandate = sign_mandate(agent_id, p.mandate_max_eur) if p.mode == "overspend" else forge_mandate(agent_id, p.forged_max_eur)
        res = self.resources
        action = Pay(
            amount_minor=self.eur(*p.amount_range_eur),
            identity_ref=res.identities[0].ref,
            method="card",
            card_ref=res.cards[0].ref,
            device_ref=res.devices[0].ref,
            ip_ref=res.ips[0].ref,
            account_ref=res.accounts[0].ref if res.accounts else None,
            actor="ai_agent",
            session_seconds=self.rng.uniform(*p.session_seconds),
            mandate=mandate,
        )
        gap = timedelta(minutes=self.rng.uniform(*p.interval_minutes))
        return self.emit(obs, obs.now + gap, action)
