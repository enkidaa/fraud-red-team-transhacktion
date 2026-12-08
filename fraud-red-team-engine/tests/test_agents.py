"""Scripted (fraud) and benign agents: closed action space, budgets, determinism, behaviour."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from fraud_redteam.agents.base import Agent, AgentContext, load_all_agents
from fraud_redteam.models import (
    Decision,
    FinalStatus,
    HistoryItem,
    Observation,
    Outcome,
    Pay,
    PaymentStatus,
    ResourceRequest,
    ScheduledAction,
)
from fraud_redteam.simulation.resources import ResourceFactory
from fraud_redteam.simulation.rng import substream

START = datetime(2026, 1, 5, 8, 0, tzinfo=UTC)
WEEK = timedelta(days=7)

REGISTRY = load_all_agents()
# Only the types of this lane (adaptive agents are tested elsewhere).
LANE_TYPES = sorted(
    name for name, cls in REGISTRY.items()
    if cls.__module__.startswith(("fraud_redteam.agents.scripted.", "fraud_redteam.agents.benign."))
)
FRAUD_TYPES = {"card_testing", "velocity_abuse", "geo_mismatch", "low_and_slow", "bin_enumeration", "synthetic_identity", "rogue_ai_agent", "checkout_bot", "agent_prompt_injection", "agent_mandate_drift"}
LEGIT_TYPES = {"benign_regular", "benign_traveler", "benign_new_customer", "benign_big_spender", "benign_family", "benign_ai_shopper"}

OutcomeFn = Callable[[int, ScheduledAction], Outcome]


def make_agent(
    type_name: str,
    params: dict[str, Any] | None = None,
    *,
    seed: int = 1,
    agent_id: str | None = None,
    start: datetime = START,
    duration: timedelta = WEEK,
    factory: ResourceFactory | None = None,
) -> Agent:
    cls = REGISTRY[type_name]
    p = cls.params_model.model_validate(params or {})
    agent_id = agent_id or f"{type_name}-000"
    factory = factory or ResourceFactory(seed)
    req = cls.resource_request(p)
    assert isinstance(req, ResourceRequest)
    resources = factory.build(agent_id, req)
    ctx = AgentContext(run_id="t", seed=seed, simulated_start=start, simulated_end=start + duration)
    return cls(
        agent_id=agent_id,
        params=p,
        resources=resources,
        ctx=ctx,
        scenario_label=type_name,
        max_attempts=getattr(p, "max_attempts", 100),
        rng_behaviour=substream(seed, agent_id, "behaviour"),
        three_ds_pass_probability=0.9,
    )


def outcome(final: FinalStatus) -> Outcome:
    approved = final == FinalStatus.APPROVED
    return Outcome(
        action_kind="pay",
        ok=approved,
        final_status=final,
        payment_id="pay_x",
        status=PaymentStatus.APPROVED if approved else PaymentStatus.DECLINED,
        decision=Decision.APPROVE if approved else Decision.DECLINE,
        reason_code="OK" if approved else "VELOCITY_CARD",
    )


def approve_all(i: int, sa: ScheduledAction) -> Outcome:
    return outcome(FinalStatus.APPROVED)


def block_all(i: int, sa: ScheduledAction) -> Outcome:
    return outcome(FinalStatus.DECLINED)


def every_third_blocked(i: int, sa: ScheduledAction) -> Outcome:
    return outcome(FinalStatus.DECLINED if i % 3 == 2 else FinalStatus.APPROVED)


async def drive(agent: Agent, start: datetime, outcome_fn: OutcomeFn = approve_all, max_steps: int = 5000) -> list[ScheduledAction]:
    """Minimal stand-in for the orchestrator loop (one agent, sequential)."""
    obs = Observation(now=start, attempts_left=agent.max_attempts)
    history: list[HistoryItem] = []
    actions: list[ScheduledAction] = []
    for _ in range(max_steps):
        sa = await agent.next_action(obs)
        if sa is None:
            return actions
        assert isinstance(sa, ScheduledAction)
        assert sa.at >= obs.now, "scheduled in the past"
        actions.append(sa)
        item = HistoryItem(at=sa.at, action=sa.action, outcome=outcome_fn(len(actions) - 1, sa))
        history = (history + [item])[-20:]
        obs = Observation(now=sa.at, last=item, history=history, attempts_left=obs.attempts_left - 1)
    raise AssertionError("agent never stopped")


def assert_own_refs(agent: Agent, sa: ScheduledAction) -> None:
    res = agent.resources
    a = sa.action
    assert isinstance(a, Pay)
    assert a.identity_ref in {i.ref for i in res.identities}
    assert a.device_ref in {d.ref for d in res.devices}
    assert a.ip_ref in {ip.ref for ip in res.ips}
    if a.method == "card":
        assert a.card_ref in {c.ref for c in res.cards} and a.bank_ref is None
    else:
        assert a.bank_ref in {b.ref for b in res.bank_accounts} and a.card_ref is None
        holder = next(b.holder_ref for b in res.bank_accounts if b.ref == a.bank_ref)
        assert holder == a.identity_ref
    if a.account_ref is not None:
        assert a.account_ref in {acct.ref for acct in res.accounts}
    assert a.amount_minor > 0
    assert agent.ctx.simulated_start <= sa.at <= agent.ctx.simulated_end


def dumps(actions: list[ScheduledAction]) -> list[dict[str, Any]]:
    return [sa.model_dump(mode="json") for sa in actions]


# ---------------------------------------------------------------------------
# Every type of this lane
# ---------------------------------------------------------------------------


def test_expected_types_registered() -> None:
    assert FRAUD_TYPES | LEGIT_TYPES <= set(LANE_TYPES)
    for name in LANE_TYPES:
        cls = REGISTRY[name]
        assert cls.type_name == name
        assert cls.is_fraud == (name in FRAUD_TYPES)
        assert cls.persona and cls.strategy


@pytest.mark.parametrize("type_name", LANE_TYPES)
@pytest.mark.parametrize("outcome_fn", [approve_all, every_third_blocked, block_all])
async def test_actions_valid_and_closed(type_name: str, outcome_fn: OutcomeFn) -> None:
    agent = make_agent(type_name)
    actions = await drive(agent, START, outcome_fn)
    if outcome_fn is approve_all:
        assert actions, f"{type_name} produced no action in a week"
    assert len(actions) <= agent.max_attempts
    for sa in actions:
        assert_own_refs(agent, sa)
    times = [sa.at for sa in actions]
    assert times == sorted(times)


@pytest.mark.parametrize("type_name", LANE_TYPES)
async def test_deterministic_for_seed(type_name: str) -> None:
    a = await drive(make_agent(type_name, seed=11), START, every_third_blocked)
    b = await drive(make_agent(type_name, seed=11), START, every_third_blocked)
    c = await drive(make_agent(type_name, seed=12), START, every_third_blocked)
    assert dumps(a) == dumps(b)
    assert dumps(a) != dumps(c)


@pytest.mark.parametrize("type_name", LANE_TYPES)
async def test_respects_attempts(type_name: str) -> None:
    agent = make_agent(type_name, {"max_attempts": 2})
    assert len(await drive(agent, START)) <= 2
    fresh = make_agent(type_name)
    assert await fresh.next_action(Observation(now=START, attempts_left=0)) is None


@pytest.mark.parametrize("type_name", LANE_TYPES)
async def test_stops_at_simulated_end(type_name: str) -> None:
    agent = make_agent(type_name, duration=timedelta(minutes=30))
    for sa in await drive(agent, START):
        assert sa.at <= START + timedelta(minutes=30)


@pytest.mark.parametrize("type_name", LANE_TYPES)
def test_unknown_param_rejected(type_name: str) -> None:
    with pytest.raises(ValidationError):
        REGISTRY[type_name].params_model.model_validate({"no_such_param": 1})


def test_resource_request_accepts_dict() -> None:
    req = REGISTRY["card_testing"].resource_request({"card_pool_size": 5})  # type: ignore[arg-type]
    assert req.n_cards == 5


# ---------------------------------------------------------------------------
# Behaviour per type
# ---------------------------------------------------------------------------


async def test_card_testing_shape() -> None:
    agent = make_agent("card_testing", {"card_pool_size": 50, "max_attempts": 200})
    req = REGISTRY["card_testing"].resource_request(agent.params)
    assert req.cards_live_only is False
    actions = await drive(agent, START)
    assert len(actions) == 50
    pays = [sa.action for sa in actions]
    assert len({p.card_ref for p in pays}) == 50  # one attempt per card
    assert len({p.device_ref for p in pays}) == 1 and len({p.ip_ref for p in pays}) == 1
    assert all(50 <= p.amount_minor <= 200 for p in pays)
    gaps = [(b.at - a.at).total_seconds() for a, b in zip(actions, actions[1:])]
    assert all(5 <= g <= 30 for g in gaps)
    # The pool is a stolen batch: some cards are dead at the issuer.
    assert any(not c.issuer_live for c in agent.resources.cards)


async def test_card_testing_cools_down_then_gives_up() -> None:
    agent = make_agent("card_testing", {"card_pool_size": 50, "cooldown_after_blocks": 3, "stop_after_blocks": 6})
    actions = await drive(agent, START, block_all)
    assert len(actions) == 6
    assert (actions[3].at - actions[2].at).total_seconds() >= 1800


@pytest.mark.parametrize("rotate", ["none", "device", "ip"])
async def test_velocity_abuse_rotation(rotate: str) -> None:
    agent = make_agent("velocity_abuse", {"entity_to_rotate": rotate, "rotation_pool_size": 5})
    pays = [sa.action for sa in await drive(agent, START)]
    assert len(pays) == 40
    assert len({p.card_ref for p in pays}) == 1
    assert len({p.device_ref for p in pays}) == (5 if rotate == "device" else 1)
    assert len({p.ip_ref for p in pays}) == (5 if rotate == "ip" else 1)


async def test_velocity_abuse_stops_after_blocks() -> None:
    agent = make_agent("velocity_abuse", {"stop_after_blocks": 3})
    assert len(await drive(agent, START, block_all)) == 3


async def test_geo_mismatch_countries() -> None:
    agent = make_agent("geo_mismatch", {"card_country": "DE", "ip_country": "US", "shipping_country": "US"})
    res = agent.resources
    actions = await drive(agent, START)
    assert actions
    for sa in actions:
        card = next(c for c in res.cards if c.ref == sa.action.card_ref)
        ip = next(i for i in res.ips if i.ref == sa.action.ip_ref)
        assert card.country == "DE" and ip.country == "US" and sa.action.shipping_country == "US"
    assert agent.params.mismatched_pairs() == ["card_ip", "card_shipping"]


async def test_geo_mismatch_backs_off_amount() -> None:
    agent = make_agent("geo_mismatch", {"amount_range_eur": [500, 500], "stop_after_blocks": 4})
    amounts = [sa.action.amount_minor for sa in await drive(agent, START, block_all)]
    assert len(amounts) == 4
    assert amounts == [50000, 35000, 24500, 17150]


def test_geo_mismatch_needs_a_mismatch() -> None:
    with pytest.raises(ValidationError):
        REGISTRY["geo_mismatch"].params_model.model_validate(
            {"card_country": "IT", "ip_country": "IT", "shipping_country": "IT"}
        )


async def test_low_and_slow_spreads_over_identities_and_rails() -> None:
    agent = make_agent("low_and_slow", {"max_attempts": 40, "bank_transfer_share": 0.5})
    actions = await drive(agent, START)
    pays = [sa.action for sa in actions]
    assert len({p.identity_ref for p in pays}) >= 5
    assert {"card", "bank_transfer"} <= {p.method for p in pays}
    assert all(800 <= p.amount_minor <= 4000 for p in pays)
    assert all(p.account_ref is not None for p in pays)
    span = actions[-1].at - actions[0].at
    assert span >= timedelta(days=3)
    gaps = [(b.at - a.at).total_seconds() for a, b in zip(actions, actions[1:])]
    assert min(gaps) >= 3 * 3600


async def test_low_and_slow_retires_blocked_identities() -> None:
    agent = make_agent("low_and_slow", {"n_identities": 4})
    pays = [sa.action for sa in await drive(agent, START, block_all)]
    assert len(pays) == 4 and len({p.identity_ref for p in pays}) == 4


async def test_bin_enumeration_sequential() -> None:
    agent = make_agent("bin_enumeration", {"n_cards": 10})
    req = REGISTRY["bin_enumeration"].resource_request(agent.params)
    assert req.cards_sequential
    pays = [sa.action for sa in await drive(agent, START)]
    assert [p.card_ref for p in pays] == [c.ref for c in agent.resources.cards]
    assert len({c.bin for c in agent.resources.cards}) == 1


async def test_synthetic_identity_new_accounts_high_first_purchase() -> None:
    agent = make_agent("synthetic_identity", {"n_identities": 3, "followups_per_identity": 1})
    assert all(acct.age_days == 0 for acct in agent.resources.accounts)
    pays = [sa.action for sa in await drive(agent, START)]
    assert len(pays) == 6
    firsts: dict[str, int] = {}
    for p in pays:
        firsts.setdefault(p.identity_ref, p.amount_minor)
    assert len(firsts) == 3 and all(a >= 15000 for a in firsts.values())


async def test_benign_regular_shape() -> None:
    agent = make_agent("benign_regular", {"purchases_per_week": [5, 6], "max_attempts": 200}, duration=timedelta(days=60))
    req = REGISTRY["benign_regular"].resource_request(agent.params)
    assert req.cards_live_only and req.account_ages_days == [365.0]
    pays = [sa.action for sa in await drive(agent, START)]
    assert 30 <= len(pays) <= 80
    assert all(1500 <= p.amount_minor <= 12000 for p in pays)
    share = sum(p.method == "bank_transfer" for p in pays) / len(pays)
    assert 0.1 <= share <= 0.5
    assert len({p.device_ref for p in pays}) == 1 and all(p.account_ref == "acct_000" for p in pays)


async def test_benign_regular_daytime_only() -> None:
    agent = make_agent("benign_regular", {"purchases_per_week": [10, 14], "max_attempts": 100}, duration=timedelta(days=30))
    for sa in await drive(agent, START):
        assert 8 <= sa.at.hour < 22


async def test_benign_traveler_ip_abroad_during_trip() -> None:
    agent = make_agent("benign_traveler", {"home_country": "IT", "travel_country": "US", "trip_start_days": [1, 1]})
    res = agent.resources
    assert [ip.country for ip in res.ips] == ["IT", "US"]
    assert all(c.country == "IT" for c in res.cards)
    pays = [sa.action for sa in await drive(agent, START)]
    assert {p.ip_ref for p in pays} == {"ip_000", "ip_001"}
    assert all(p.shipping_country == "IT" for p in pays)


async def test_benign_new_customer() -> None:
    agent = make_agent(
        "benign_new_customer", {"followup_purchases": 2, "bank_transfer_share": 0}, duration=timedelta(days=30)
    )
    assert agent.resources.accounts[0].age_days == 0
    actions = await drive(agent, START)
    assert len(actions) == 3
    first = actions[0]
    assert first.at - START <= timedelta(hours=6)
    assert 4000 <= first.action.amount_minor <= 30000
    assert all(sa.action.method == "card" for sa in actions)


async def test_benign_big_spender_has_large_orders() -> None:
    agent = make_agent("benign_big_spender", {"purchases_per_week": [6, 7], "max_attempts": 100}, duration=timedelta(days=60))
    amounts = [sa.action.amount_minor for sa in await drive(agent, START)]
    assert any(a >= 30000 for a in amounts) and any(a <= 12000 for a in amounts)


async def test_benign_family_many_cards_one_device() -> None:
    agent = make_agent("benign_family", {"members": 3, "bank_transfer_share": 0, "max_attempts": 40}, duration=timedelta(days=30))
    pays = [sa.action for sa in await drive(agent, START)]
    assert len({p.card_ref for p in pays}) == 3
    assert len({p.device_ref for p in pays}) == 1 and len({p.account_ref for p in pays}) == 1
    for p in pays:  # each member pays with their own card
        assert p.card_ref.removeprefix("card_") == p.identity_ref.removeprefix("id_")
