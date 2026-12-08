"""Scenario files: schema, agent params, resource budget, expected traffic mix."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest
import yaml

from fraud_redteam.models import ScenarioConfig, ScheduledAction
from fraud_redteam.simulation.resources import ResourceFactory
from tests.test_agents import REGISTRY, approve_all, assert_own_refs, drive, make_agent

SCENARIO_DIR = Path("config/scenarios")
SCENARIO_FILES = sorted(SCENARIO_DIR.glob("*.yaml"))
DOC_IPS = 3 * 254  # usable hosts in the three RFC 5737 ranges


def load(path: Path) -> ScenarioConfig:
    with open(path, encoding="utf-8") as fh:
        return ScenarioConfig.model_validate(yaml.safe_load(fh))


async def simulate(cfg: ScenarioConfig) -> list[tuple[str, bool, ScheduledAction]]:
    """Run every agent of a scenario alone with approve-all outcomes (upper bound of traffic)."""
    factory = ResourceFactory(cfg.seed)
    end = cfg.simulated_start + cfg.simulated_duration
    out: list[tuple[str, bool, ScheduledAction]] = []
    for spec_i, spec in enumerate(cfg.agents):
        for k in range(spec.count):
            agent_id = f"{spec.type}-{spec_i:02d}-{k:03d}"
            start = cfg.simulated_start + spec.start_offset
            agent = make_agent(
                spec.type, spec.params, seed=cfg.seed, agent_id=agent_id, start=cfg.simulated_start,
                duration=cfg.simulated_duration, factory=factory,
            )
            for sa in await drive(agent, start, approve_all):
                assert_own_refs(agent, sa)
                assert sa.at <= end
                out.append((spec.type, agent.is_fraud, sa))
    return out


def test_expected_scenarios_exist() -> None:
    names = {p.stem for p in SCENARIO_FILES}
    assert {"smoke", "demo", "live-demo"} <= names


@pytest.mark.parametrize("path", SCENARIO_FILES, ids=lambda p: p.stem)
def test_scenario_validates(path: Path) -> None:
    cfg = load(path)
    assert cfg.target == "mock-local"
    assert cfg.id == path.stem
    n_ips = 0
    for spec in cfg.agents:
        assert spec.type in REGISTRY, f"unknown agent type {spec.type}"
        cls = REGISTRY[spec.type]
        params = cls.params_model.model_validate(spec.params)
        req = cls.resource_request(params)
        n_ips += req.n_ips * spec.count
        assert spec.start_offset < cfg.simulated_duration
    assert n_ips < DOC_IPS


async def test_smoke_scenario() -> None:
    cfg = load(SCENARIO_DIR / "smoke.yaml")
    assert cfg.simulated_duration.total_seconds() == 3600
    assert not cfg.settlement.stripe.enabled and not cfg.settlement.obp.enabled
    fraud = [s for s in cfg.agents if REGISTRY[s.type].is_fraud]
    legit = [s for s in cfg.agents if not REGISTRY[s.type].is_fraud]
    assert sum(s.count for s in fraud) == 1 and sum(s.count for s in legit) == 3
    traffic = await simulate(cfg)
    per_type = Counter(t for t, _, _ in traffic)
    for spec in cfg.agents:
        assert per_type[spec.type] >= 1, f"{spec.type} idle in the smoke run"
    assert len(traffic) <= cfg.budget.max_transactions


async def test_demo_scenario() -> None:
    cfg = load(SCENARIO_DIR / "demo.yaml")
    assert cfg.simulated_duration.days == 7
    assert 1000 <= cfg.budget.max_transactions <= 2000
    assert not cfg.settlement.stripe.enabled and not cfg.settlement.obp.enabled
    types = {s.type for s in cfg.agents}
    assert {"card_testing", "velocity_abuse", "geo_mismatch", "low_and_slow"} <= types
    assert {"benign_regular", "benign_traveler", "benign_new_customer"} <= types
    legit_agents = sum(s.count for s in cfg.agents if not REGISTRY[s.type].is_fraud)
    assert 20 <= legit_agents <= 40
    assert cfg.expectations.min_detection_rate is not None
    assert cfg.expectations.max_false_positive_rate is not None
    rotations = {s.params.get("entity_to_rotate", "none") for s in cfg.agents if s.type == "velocity_abuse"}
    assert rotations == {"none", "device", "ip"}
    traffic = await simulate(cfg)
    n_fraud = sum(1 for _, f, _ in traffic if f)
    n_legit = len(traffic) - n_fraud
    assert 300 <= len(traffic) <= cfg.budget.max_transactions
    assert n_legit >= 150 and n_fraud >= 150


async def test_live_demo_scenario() -> None:
    cfg = load(SCENARIO_DIR / "live-demo.yaml")
    assert cfg.settlement.stripe.enabled and cfg.settlement.stripe.max_live_calls == 10
    assert cfg.settlement.obp.enabled and cfg.settlement.obp.max_live_calls == 8
    traffic = await simulate(cfg)
    assert 30 <= len(traffic) <= cfg.budget.max_transactions <= 60
    mix = Counter((is_fraud, sa.action.method) for _, is_fraud, sa in traffic)
    for key in [(False, "card"), (False, "bank_transfer"), (True, "card"), (True, "bank_transfer")]:
        assert mix[key] >= 2, f"missing traffic {key}: {mix}"
