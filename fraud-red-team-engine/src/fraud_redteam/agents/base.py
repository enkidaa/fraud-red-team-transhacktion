"""Agent interface and registry.

An agent never builds a request. It returns a ScheduledAction from a closed action
space whose resources are references (card_ref, device_ref, ...) into its own pool;
the orchestrator resolves them and sends the request through the GuardedTarget.

Adding an agent type = adding one module under agents/scripted, agents/benign or
agents/adaptive with a class decorated by @register_agent. No central list to edit.
"""

from __future__ import annotations

import importlib
import pkgutil
import random
from abc import ABC, abstractmethod
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any, ClassVar

import httpx
from pydantic import BaseModel

from fraud_redteam.models import (
    AgentResources,
    GroundTruth,
    Observation,
    ResourceRequest,
    ScheduledAction,
    StopReason,
)


class AgentContext(BaseModel):
    """Run-level facts an agent may read. Nothing about other agents' ground truth."""

    model_config = {"arbitrary_types_allowed": True}
    run_id: str
    seed: int
    simulated_start: datetime
    simulated_end: datetime
    # Builds an allowlisted HTTP client (kind "llm" only). Set by the orchestrator.
    http_client_factory: Callable[[str], httpx.AsyncClient] | None = None
    # Called before every LLM request: enforces the LLM call budget and the kill switch.
    llm_budget_hook: Callable[[], None] | None = None
    # Audit callback: (event_type, payload) -> None
    audit_hook: Callable[[str, dict[str, Any]], None] | None = None


class Agent(ABC):
    type_name: ClassVar[str]
    is_fraud: ClassVar[bool]
    persona: ClassVar[str]
    strategy: ClassVar[str]
    params_model: ClassVar[type[BaseModel]]

    def __init__(
        self,
        agent_id: str,
        params: BaseModel,
        resources: AgentResources,
        ctx: AgentContext,
        scenario_label: str,
        max_attempts: int,
        rng_behaviour: random.Random,
        three_ds_pass_probability: float,
    ) -> None:
        self.id = agent_id
        self.params = params
        self.resources = resources
        self.ctx = ctx
        self.ground_truth = GroundTruth(is_fraud=self.is_fraud, scenario=scenario_label, agent_type=self.type_name)
        self.max_attempts = max_attempts
        self.rng = rng_behaviour
        self.three_ds_pass_probability = three_ds_pass_probability

    @classmethod
    @abstractmethod
    def resource_request(cls, params: BaseModel) -> ResourceRequest:
        """Resources this agent needs, declared before the run starts."""

    @abstractmethod
    async def next_action(self, obs: Observation) -> ScheduledAction | None:
        """Next action at a simulated time >= obs.now, or None when the agent is done."""

    def on_stop(self, reason: StopReason) -> None:  # noqa: B027 - optional hook
        pass

    # Small helpers shared by concrete agents
    def jitter(self, low_s: float, high_s: float) -> timedelta:
        return timedelta(seconds=self.rng.uniform(low_s, high_s))

    def eur(self, low: float, high: float) -> int:
        return max(1, round(self.rng.uniform(low, high) * 100))


_REGISTRY: dict[str, type[Agent]] = {}


def register_agent(cls: type[Agent]) -> type[Agent]:
    if cls.type_name in _REGISTRY and _REGISTRY[cls.type_name] is not cls:
        raise ValueError(f"duplicate agent type {cls.type_name}")
    _REGISTRY[cls.type_name] = cls
    return cls


def load_all_agents() -> dict[str, type[Agent]]:
    for sub in ("scripted", "benign", "adaptive"):
        pkg = importlib.import_module(f"fraud_redteam.agents.{sub}")
        for mod in pkgutil.iter_modules(pkg.__path__):
            importlib.import_module(f"fraud_redteam.agents.{sub}.{mod.name}")
    return dict(_REGISTRY)


def get_agent_class(type_name: str) -> type[Agent]:
    registry = load_all_agents()
    if type_name not in registry:
        raise KeyError(f"unknown agent type {type_name!r}; known: {sorted(registry)}")
    return registry[type_name]
