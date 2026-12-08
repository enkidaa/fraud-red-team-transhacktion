"""adaptive_bandit: the no-LLM baseline of the adaptive attacker (spec, phase 2).

Binary search on the amount threshold plus a factored epsilon-greedy bandit over
method / device / IP / instrument rotation / wait / shipping. Fully deterministic
given the agent's behaviour RNG.
"""

from __future__ import annotations

from typing import ClassVar

from pydantic import BaseModel

from fraud_redteam.agents.adaptive.policy import AdaptiveAttacker, AdaptiveParams
from fraud_redteam.agents.base import register_agent
from fraud_redteam.models import Observation, ScheduledAction


class AdaptiveBanditParams(AdaptiveParams):
    pass


@register_agent
class AdaptiveBanditAgent(AdaptiveAttacker):
    type_name: ClassVar[str] = "adaptive_bandit"
    persona: ClassVar[str] = "adaptive attacker (bandit baseline)"
    strategy: ClassVar[str] = (
        "Binary search on the amount that triggers challenge/decline, epsilon-greedy bandit over "
        "payment method, device/IP/instrument rotation, wait interval and shipping country; "
        "maximises approved fraudulent amount within the attempt budget."
    )
    params_model: ClassVar[type[BaseModel]] = AdaptiveBanditParams

    async def next_action(self, obs: Observation) -> ScheduledAction | None:
        self.ingest(obs)
        if self.should_stop(obs):
            return None
        pay, wait_s, arms = self.bandit_choice(obs)
        return self.schedule(obs, pay, wait_s, arms, source="bandit", note={"threshold": self.threshold.snapshot()})
