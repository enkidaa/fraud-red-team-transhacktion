"""Helpers shared by the adaptive agent tests (no tests here)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from fraud_redteam.agents.adaptive.policy import AdaptiveAttacker
from fraud_redteam.agents.base import AgentContext
from fraud_redteam.models import (
    Decision,
    FinalStatus,
    HistoryItem,
    Observation,
    Outcome,
    Pay,
    PaymentStatus,
    ScheduledAction,
)
from fraud_redteam.simulation.resources import ResourceFactory
from fraud_redteam.simulation.rng import substream

SIM_START = datetime(2026, 1, 5, 8, 0, tzinfo=UTC)
TOY_THRESHOLD_MINOR = 250_00


def make_agent(
    cls: type[AdaptiveAttacker],
    params: dict[str, Any] | None = None,
    *,
    seed: int = 42,
    max_attempts: int = 60,
    agent_id: str = "adaptive-1",
    sim_days: int = 30,
    **ctx_kwargs: Any,
) -> AdaptiveAttacker:
    p = cls.params_model.model_validate(params or {})
    resources = ResourceFactory(seed).build(agent_id, cls.resource_request(p))
    ctx = AgentContext(
        run_id="test-run",
        seed=seed,
        simulated_start=SIM_START,
        simulated_end=SIM_START + timedelta(days=sim_days),
        **ctx_kwargs,
    )
    return cls(
        agent_id=agent_id,
        params=p,
        resources=resources,
        ctx=ctx,
        scenario_label="adaptive",
        max_attempts=max_attempts,
        rng_behaviour=substream(seed, agent_id, "behaviour"),
        three_ds_pass_probability=0.1,
    )


def outcome(decision: Decision, status: PaymentStatus, final: FinalStatus, reason: str) -> Outcome:
    return Outcome(
        action_kind="pay",
        ok=final == FinalStatus.APPROVED,
        final_status=final,
        payment_id="pay_test",
        status=status,
        decision=decision,
        reason_code=reason,
    )


def toy_oracle(agent: AdaptiveAttacker, pay: Pay) -> Outcome:
    """Foreign shipping -> decline; amount above 250 EUR -> 3DS challenge (failed); dead card -> issuer decline."""
    if pay.shipping_country is not None:
        return outcome(Decision.DECLINE, PaymentStatus.DECLINED, FinalStatus.DECLINED, "GEO_MISMATCH")
    if pay.amount_minor > TOY_THRESHOLD_MINOR:
        return outcome(Decision.CHALLENGE_3DS, PaymentStatus.CHALLENGE_FAILED, FinalStatus.CHALLENGE_FAILED, "HIGH_AMOUNT")
    if pay.method == "card":
        card = next(c for c in agent.resources.cards if c.ref == pay.card_ref)
        if not card.issuer_live:
            return outcome(Decision.APPROVE, PaymentStatus.ISSUER_DECLINED, FinalStatus.ISSUER_DECLINED, "ISSUER_DECLINED")
    return outcome(Decision.APPROVE, PaymentStatus.APPROVED, FinalStatus.APPROVED, "OK")


async def run_episode(
    agent: AdaptiveAttacker,
    oracle: Callable[[AdaptiveAttacker, Pay], Outcome] = toy_oracle,
    n_max: int | None = None,
) -> list[tuple[ScheduledAction, Outcome]]:
    now = SIM_START
    last: HistoryItem | None = None
    history: list[HistoryItem] = []
    approved = 0
    steps: list[tuple[ScheduledAction, Outcome]] = []
    for i in range(n_max or agent.max_attempts):
        obs = Observation(
            now=now,
            last=last,
            history=history[-8:],
            attempts_left=agent.max_attempts - i,
            approved_amount_minor=approved,
        )
        scheduled = await agent.next_action(obs)
        if scheduled is None:
            break
        assert scheduled.at >= now
        pay = scheduled.action
        assert isinstance(pay, Pay)
        out = oracle(agent, pay)
        if out.final_status == FinalStatus.APPROVED:
            approved += pay.amount_minor
        last = HistoryItem(at=scheduled.at, action=pay, outcome=out)
        history.append(last)
        now = scheduled.at
        steps.append((scheduled, out))
    return steps


def assert_own_refs(agent: AdaptiveAttacker, pay: Pay) -> None:
    res = agent.resources
    assert pay.identity_ref in {i.ref for i in res.identities}
    assert pay.device_ref in {d.ref for d in res.devices}
    assert pay.ip_ref in {i.ref for i in res.ips}
    if pay.method == "card":
        assert pay.card_ref in {c.ref for c in res.cards} and pay.bank_ref is None
    else:
        assert pay.bank_ref in {b.ref for b in res.bank_accounts} and pay.card_ref is None
    assert pay.account_ref in {a.ref for a in res.accounts} | {None}
