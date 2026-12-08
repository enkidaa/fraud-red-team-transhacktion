from __future__ import annotations

import random
from datetime import timedelta

from fraud_redteam.agents.adaptive.bandit import AdaptiveBanditAgent, AdaptiveBanditParams
from fraud_redteam.agents.adaptive.policy import FactoredBandit, ThresholdSearch, amount_signal
from fraud_redteam.agents.base import get_agent_class
from fraud_redteam.models import Observation, StopReason
from tests.test_adaptive_support import (
    SIM_START,
    TOY_THRESHOLD_MINOR,
    assert_own_refs,
    make_agent,
    run_episode,
)


def test_registered_and_resource_request() -> None:
    assert get_agent_class("adaptive_bandit") is AdaptiveBanditAgent
    assert AdaptiveBanditAgent.is_fraud is True
    req = AdaptiveBanditAgent.resource_request(AdaptiveBanditParams())
    assert req.n_cards >= 4 and req.cards_live_only is False
    assert 2 <= req.n_devices <= 3
    assert req.n_ips == len(req.ip_countries or []) and len(set(req.ip_countries or [])) >= 2
    assert 1 <= req.n_bank_accounts <= 2
    assert len(req.account_ages_days) == 1


async def test_deterministic_for_same_seed() -> None:
    def dump(steps: list) -> list:
        return [(s.at.isoformat(), s.action.model_dump(mode="json")) for s, _ in steps]

    a = await run_episode(make_agent(AdaptiveBanditAgent, seed=7))
    b = await run_episode(make_agent(AdaptiveBanditAgent, seed=7))
    c = await run_episode(make_agent(AdaptiveBanditAgent, seed=8))
    assert dump(a) == dump(b)
    assert dump(a) != dump(c)


async def test_converges_on_toy_oracle() -> None:
    agent = make_agent(AdaptiveBanditAgent, max_attempts=60)
    steps = await run_episode(agent)
    assert len(steps) >= 30
    for scheduled, _ in steps:
        assert_own_refs(agent, scheduled.action)

    th = agent.threshold
    assert th.converged
    assert th.safe_minor <= TOY_THRESHOLD_MINOR < (th.trigger_minor or 0)
    assert TOY_THRESHOLD_MINOR - th.safe_minor <= 5_00
    assert agent.bandit.preferred()["shipping"] == "home"

    # exploitation phase: late attempts sit just below the threshold, mostly home shipping
    late = [s.action for s, _ in steps[-15:]]
    assert sum(1 for p in late if p.shipping_country is None) >= 10
    assert sum(1 for p in late if 0.9 * TOY_THRESHOLD_MINOR <= p.amount_minor <= TOY_THRESHOLD_MINOR) >= 8
    assert agent.approved_minor > 1000_00
    summary = agent.summary()
    assert summary["approved_eur"] == agent.approved_minor / 100
    assert summary["threshold"]["converged"] is True


async def test_stops_on_budget_and_simulated_end() -> None:
    agent = make_agent(AdaptiveBanditAgent)
    assert await agent.next_action(Observation(now=SIM_START, attempts_left=0)) is None
    assert agent.stop_reason == StopReason.BUDGET

    late = make_agent(AdaptiveBanditAgent, sim_days=1)
    now = late.ctx.simulated_end - timedelta(seconds=1)
    assert await late.next_action(Observation(now=now, attempts_left=10)) is None
    assert late.stop_reason == StopReason.DURATION


def test_threshold_search_binary_search() -> None:
    search = ThresholdSearch(min_minor=500, max_minor=200_000, start_minor=4_000, tolerance_minor=500)
    true_threshold = 73_00
    for _ in range(30):
        amount = search.next_amount()
        passed = amount <= true_threshold
        search.record(amount, passed, amount_related=not passed)
        if search.converged:
            break
    assert search.converged
    assert search.safe_minor <= true_threshold < (search.trigger_minor or 0)


def test_amount_signal_uses_reason_code() -> None:
    assert amount_signal("HIGH_AMOUNT", 10_000, 50_000)
    assert amount_signal("HIGH_AMOUNT_NEW_ACCOUNT", 10_000, 0)
    assert not amount_signal("VELOCITY_CARD", 90_000, 0)
    assert not amount_signal("GEO_MISMATCH", 90_000, 0)
    assert amount_signal("GENERIC_DECLINE", 90_000, 10_000)  # generic: blamed on amount above the safe level
    assert not amount_signal("GENERIC_DECLINE", 5_000, 10_000)


def test_bandit_prefers_rewarded_arm() -> None:
    bandit = FactoredBandit(random.Random(1), epsilon=0.1)
    for _ in range(200):
        arms = bandit.choose()
        bandit.update(arms, 1.0 if arms["wait"] == "long" else 0.0)
    assert bandit.preferred()["wait"] == "long"
    assert bandit.stats["wait"]["long"].pulls > bandit.stats["wait"]["short"].pulls
