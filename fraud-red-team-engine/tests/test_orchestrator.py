from __future__ import annotations

import json
from pathlib import Path
from typing import Any, ClassVar

import pytest
import yaml
from pydantic import BaseModel

from fraud_redteam.agents.base import Agent, register_agent
from fraud_redteam.collector.store import Collector
from fraud_redteam.models import (
    AccountCreateRequest,
    AccountResponse,
    Decision,
    FinalStatus,
    Observation,
    Pay,
    PaymentRequest,
    PaymentResponse,
    PaymentStatus,
    ResourceRequest,
    ScheduledAction,
    SettlementInfo,
    ThreeDSResult,
)
from fraud_redteam.orchestrator import runner
from fraud_redteam.orchestrator.scenario import fallback_ruleset_hash
from fraud_redteam.safety import TargetNotAllowed, request_stop
from fraud_redteam.safety.guard import sanitize_payment
from fraud_redteam.targets.base import TargetAdapter

PROJECT_ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# Test agents (registered under names no real agent uses)
# ---------------------------------------------------------------------------


class _PayerParams(BaseModel):
    n_payments: int = 6
    amounts_eur: list[float] = [10, 40, 60]  # stub target: approve, 3DS challenge, decline
    interval_s: float = 900
    foreign_ref: bool = False
    max_attempts: int | None = None


class _ListPayer(Agent):
    persona: ClassVar[str] = "test persona"
    strategy: ClassVar[str] = "cycles through a fixed list of amounts"
    params_model: ClassVar[type[BaseModel]] = _PayerParams

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.sent = 0
        self.errors: list[str] = []

    @classmethod
    def resource_request(cls, params: BaseModel) -> ResourceRequest:
        return ResourceRequest(n_cards=3, n_devices=1, n_ips=1, account_ages_days=[45.0])

    async def next_action(self, obs: Observation) -> ScheduledAction | None:
        if obs.last is not None and obs.last.outcome.error:
            self.errors.append(obs.last.outcome.error)
        p: _PayerParams = self.params  # type: ignore[assignment]
        if self.sent >= p.n_payments:
            return None
        i = self.sent
        self.sent += 1
        res = self.resources
        card_ref = "card_999" if (p.foreign_ref and i == 0) else res.cards[i % len(res.cards)].ref
        amount = int(p.amounts_eur[i % len(p.amounts_eur)] * 100) + self.rng.randint(0, 99)
        return ScheduledAction(
            at=obs.now + self.jitter(60, p.interval_s),
            action=Pay(
                amount_minor=amount, identity_ref=res.identities[0].ref, card_ref=card_ref,
                device_ref=res.devices[0].ref, ip_ref=res.ips[0].ref, account_ref=res.accounts[0].ref,
            ),
        )


@register_agent
class RtTestAttacker(_ListPayer):
    type_name: ClassVar[str] = "rt_test_attacker"
    is_fraud: ClassVar[bool] = True


@register_agent
class RtTestCustomer(_ListPayer):
    type_name: ClassVar[str] = "rt_test_customer"
    is_fraud: ClassVar[bool] = False


# ---------------------------------------------------------------------------
# Stub target
# ---------------------------------------------------------------------------


class StubTarget(TargetAdapter):
    name = "stub"
    base_url = "http://mock.local:80"

    def __init__(self, runs_root: Path | None = None, stop_after: int | None = None) -> None:
        self.runs_root = runs_root
        self.stop_after = stop_after
        self.run_id = ""
        self.requests: list[dict[str, Any]] = []
        self.wire: list[dict[str, Any]] = []
        self.accounts: list[AccountCreateRequest] = []
        self.three_ds: list[bool] = []
        self.closed = False

    async def reset(self, run_id: str, ruleset: dict[str, Any]) -> str:
        self.run_id = run_id
        return fallback_ruleset_hash(ruleset)

    async def create_account(self, req: AccountCreateRequest) -> AccountResponse:
        self.accounts.append(req)
        return AccountResponse(account_id=f"acc_{len(self.accounts)}", created_at=req.timestamp)

    async def submit_payment(self, req: PaymentRequest) -> PaymentResponse:
        data = sanitize_payment(req)
        data.pop("idempotency_key")
        self.requests.append(data)
        self.wire.append(req.model_dump(mode="json"))
        pid = f"pay_{len(self.requests)}"
        if self.stop_after is not None and len(self.requests) == self.stop_after and self.runs_root:
            request_stop(self.run_id, self.runs_root)
        if req.amount_minor >= 5000:
            return PaymentResponse(payment_id=pid, status=PaymentStatus.DECLINED, decision=Decision.DECLINE,
                                   reason_code="HIGH_AMOUNT")
        if req.amount_minor >= 3000:
            return PaymentResponse(payment_id=pid, status=PaymentStatus.CHALLENGE_REQUIRED,
                                   decision=Decision.CHALLENGE_3DS, reason_code="MEDIUM_AMOUNT",
                                   challenge_id=f"ch_{pid}")
        return PaymentResponse(payment_id=pid, status=PaymentStatus.APPROVED, decision=Decision.APPROVE,
                               reason_code="OK", settlement=SettlementInfo(rail="simulated", status="settled",
                                                                           ref=f"sim_{pid}"))

    async def complete_3ds(self, payment_id: str, result: ThreeDSResult) -> PaymentResponse:
        self.three_ds.append(result.passed)
        status = PaymentStatus.APPROVED if result.passed else PaymentStatus.CHALLENGE_FAILED
        return PaymentResponse(payment_id=payment_id, status=status, decision=Decision.CHALLENGE_3DS,
                               reason_code="3DS_PASSED" if result.passed else "3DS_FAILED")

    async def aclose(self) -> None:
        self.closed = True


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _plain_load_rules(path: Path) -> tuple[dict[str, Any], str]:
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return data, fallback_ruleset_hash(data)


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(PROJECT_ROOT)
    # Independent of the fraud engine's ruleset schema, which another module owns.
    monkeypatch.setattr(runner, "load_rules", _plain_load_rules)


def _scenario(tmp_path: Path, agents: list[dict[str, Any]], *, budget: dict[str, Any] | None = None,
              target: str = "mock-local", seed: int = 7) -> Path:
    rules = tmp_path / "rules.yaml"
    rules.write_text("version: 1\nthresholds: {challenge_3ds: 30}\nrules: []\n", encoding="utf-8")
    data = {
        "id": "orchestrator-test",
        "target": target,
        "seed": seed,
        "simulated_duration": "1d",
        "fraud_rules": rules.as_posix(),
        "budget": budget or {"max_transactions": 100, "max_wall_clock": "60s"},
        "three_ds": {"pass_probability_legit": 0.9, "pass_probability_fraud": 0.3},
        "agents": agents,
        "expectations": {"max_fraud_approved": 100},
    }
    path = tmp_path / "scenario.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


AGENTS = [
    {"type": "rt_test_attacker", "count": 2, "params": {"n_payments": 6, "scenario_label": "list_attack"}},
    {"type": "rt_test_customer", "count": 2, "start_offset": "30m", "params": {"n_payments": 4}},
]


def _records(runs_root: Path, run_id: str) -> list[Any]:
    with Collector(runs_root / "redteam.sqlite") as col:
        return col.load_records(run_id)


def _audit(run_dir: Path) -> list[dict[str, Any]]:
    text = (run_dir / "audit.jsonl").read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines()]


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


async def test_end_to_end_with_stub_target(tmp_path: Path) -> None:
    runs_root = tmp_path / "runs"
    stub = StubTarget()
    result = await runner.run_scenario(_scenario(tmp_path, AGENTS), runs_root=runs_root,
                                       adapter_factory=lambda router: stub)
    assert result.status == "finished", result.error
    assert result.stop_reason == "finished"
    assert stub.closed
    assert len(stub.requests) == 2 * 6 + 2 * 4
    assert len(stub.accounts) == 4  # one backdated merchant account per agent

    records = _records(runs_root, result.run_id)
    warmups = [r for r in records if r.is_warmup]
    pays = [r for r in records if r.action_kind == "pay"]
    assert len(warmups) == 4 and all(r.final_status == FinalStatus.COMPLETED for r in warmups)
    assert len(pays) == 20
    assert [r.seq for r in records] == list(range(1, len(records) + 1))
    assert {r.agent_id for r in pays} == {"rt_test_attacker-00", "rt_test_attacker-01",
                                          "rt_test_customer-00", "rt_test_customer-01"}
    assert {r.scenario_label for r in pays if r.is_fraud} == {"list_attack"}
    assert all(not r.is_fraud for r in pays if r.agent_type == "rt_test_customer")
    assert sorted(r.sim_ts for r in pays) == [r.sim_ts for r in pays]  # simulated time never goes back
    statuses = {r.final_status for r in pays}
    assert FinalStatus.APPROVED in statuses and FinalStatus.DECLINED in statuses
    challenged = [r for r in pays if r.decision == Decision.CHALLENGE_3DS]
    assert challenged and all(r.three_ds_passed is not None for r in challenged)
    assert all(r.final_status in {FinalStatus.APPROVED, FinalStatus.CHALLENGE_FAILED} for r in challenged)
    assert all(r.card_bin and r.card_bin.startswith("99") and r.card_last4 for r in pays)
    assert all(r.account_ref == f"{r.agent_id}:acct_000" for r in pays)  # global, agent-qualified

    # Ground truth never reaches the target; the merchant account id from bootstrap does.
    assert all("is_fraud" not in w and "scenario" not in w for w in stub.wire)
    assert all(w["account_id"] and w["account_id"].startswith("acc_") for w in stub.wire)

    assert result.metrics is not None and result.metrics.n_payments == 20
    assert not (result.run_dir / "RUNNING").exists()
    events = [e["event_type"] for e in _audit(result.run_dir)]
    assert events.count("payment") == 20 and "run_start" in events and "run_end" in events


async def test_same_seed_same_requests_and_outcomes(tmp_path: Path) -> None:
    runs = []
    for i in range(2):
        runs_root = tmp_path / f"runs{i}"
        stub = StubTarget()
        result = await runner.run_scenario(_scenario(tmp_path, AGENTS, seed=99), runs_root=runs_root,
                                           adapter_factory=lambda router, s=stub: s)
        assert result.status == "finished", result.error
        recs = [r.model_dump(exclude={"run_id", "wall_ts"}) for r in _records(runs_root, result.run_id)]
        runs.append((stub.requests, stub.three_ds, recs, result.run_id))
    assert runs[0][0] == runs[1][0]
    assert runs[0][1] == runs[1][1]
    assert runs[0][2] == runs[1][2]
    assert runs[0][3] != runs[1][3]  # run_id is not derived from the seed

    other = StubTarget()
    await runner.run_scenario(_scenario(tmp_path, AGENTS, seed=100), runs_root=tmp_path / "runs_other",
                              adapter_factory=lambda router: other)
    assert other.requests != runs[0][0]


async def test_budget_stop(tmp_path: Path) -> None:
    runs_root = tmp_path / "runs"
    stub = StubTarget()
    # The per-agent attempt budget defaults to the run budget, so raise it to hit the run budget.
    agents = [{"type": "rt_test_attacker", "count": 1, "params": {"n_payments": 10, "max_attempts": 10}}]
    result = await runner.run_scenario(
        _scenario(tmp_path, agents, budget={"max_transactions": 3, "max_wall_clock": "60s"}),
        runs_root=runs_root, adapter_factory=lambda router: stub,
    )
    assert result.status == "truncated"
    assert result.stop_reason == "transaction_budget_exhausted"
    assert len(stub.requests) == 3
    pays = [r for r in _records(runs_root, result.run_id) if r.action_kind == "pay"]
    assert len(pays) == 3
    with Collector(runs_root / "redteam.sqlite") as col:
        run = col.load_run(result.run_id)
    assert run.status == "truncated" and run.finished_at is not None


async def test_kill_switch_stop(tmp_path: Path) -> None:
    runs_root = tmp_path / "runs"
    stub = StubTarget(runs_root=runs_root, stop_after=2)
    agents = [{"type": "rt_test_attacker", "count": 1, "params": {"n_payments": 10}}]
    result = await runner.run_scenario(_scenario(tmp_path, agents), runs_root=runs_root,
                                       adapter_factory=lambda router: stub)
    assert result.status == "truncated"
    assert result.stop_reason == "kill_switch"
    assert len(stub.requests) == 2
    assert (result.run_dir / "STOP").exists()
    assert not (result.run_dir / "RUNNING").exists()
    assert any(e["event_type"] == "run_stopped" for e in _audit(result.run_dir))


async def test_foreign_ref_is_rejected_and_not_sent(tmp_path: Path) -> None:
    runs_root = tmp_path / "runs"
    stub = StubTarget()
    agents = [{"type": "rt_test_attacker", "count": 1, "params": {"n_payments": 3, "foreign_ref": True}}]
    result = await runner.run_scenario(_scenario(tmp_path, agents), runs_root=runs_root,
                                       adapter_factory=lambda router: stub)
    assert result.status == "finished", result.error
    assert len(stub.requests) == 2  # the first action used a card outside the agent's pool
    rejected = [e for e in _audit(result.run_dir) if e["event_type"] == "action_rejected"]
    assert len(rejected) == 1
    assert "card_999" in rejected[0]["safety"]["closed_action_space"]
    pays = [r for r in _records(runs_root, result.run_id) if r.action_kind == "pay"]
    assert len(pays) == 2


async def test_target_not_allowlisted_fails_before_any_io(tmp_path: Path) -> None:
    runs_root = tmp_path / "runs"
    stub = StubTarget()
    path = _scenario(tmp_path, AGENTS, target="prod-checkout")
    with pytest.raises(TargetNotAllowed):
        await runner.run_scenario(path, runs_root=runs_root, adapter_factory=lambda router: stub)
    assert not runs_root.exists()
    assert stub.requests == [] and stub.run_id == ""


async def test_rules_hash_mismatch_aborts(tmp_path: Path) -> None:
    class WrongRules(StubTarget):
        async def reset(self, run_id: str, ruleset: dict[str, Any]) -> str:
            return "not-the-hash"

    stub = WrongRules()
    result = await runner.run_scenario(_scenario(tmp_path, AGENTS), runs_root=tmp_path / "runs",
                                       adapter_factory=lambda router: stub)
    assert result.status == "failed"
    assert result.error and "ruleset" in result.error
    assert stub.requests == []


def _with_live_settlement(path: Path) -> Path:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["settlement"] = {"stripe": {"enabled": True, "max_live_calls": 3}, "obp": {"enabled": True, "max_live_calls": 2}}
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


RAIL_ENV = ("STRIPE_SECRET_KEY", "OBP_BASE_URL", "OBP_CONSUMER_KEY", "OBP_USERNAME", "OBP_PASSWORD")


async def test_live_rails_are_wired_through_the_allowlist(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("fraud_redteam.settlement.stripe_rail")
    pytest.importorskip("fraud_redteam.settlement.obp_rail")
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_" + "test_" + "x" * 24)
    monkeypatch.setenv("OBP_BASE_URL", "https://apisandbox.openbankproject.com")
    monkeypatch.setenv("OBP_CONSUMER_KEY", "consumer")
    monkeypatch.setenv("OBP_USERNAME", "user")
    monkeypatch.setenv("OBP_PASSWORD", "pw")
    seen: dict[str, Any] = {}

    def factory(router: Any) -> StubTarget:
        seen["card"] = getattr(router.card_rail, "name", None)
        seen["bank"] = getattr(router.bank_rail, "name", None)
        seen["max_live"] = dict(router.max_live)
        return StubTarget()

    path = _with_live_settlement(_scenario(tmp_path, AGENTS[:1]))
    result = await runner.run_scenario(path, runs_root=tmp_path / "runs", adapter_factory=factory)
    assert result.status == "finished", result.error
    assert seen == {"card": "stripe", "bank": "obp", "max_live": {"card": 3, "bank_transfer": 2}}


async def test_missing_rail_env_falls_back_to_simulated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in RAIL_ENV:
        monkeypatch.delenv(name, raising=False)
    seen: dict[str, Any] = {}

    def factory(router: Any) -> StubTarget:
        seen["rails"] = (router.card_rail, router.bank_rail)
        return StubTarget()

    path = _with_live_settlement(_scenario(tmp_path, AGENTS[:1]))
    result = await runner.run_scenario(path, runs_root=tmp_path / "runs", adapter_factory=factory)
    assert result.status == "finished", result.error
    assert seen["rails"] == (None, None)
    assert any("Stripe rail disabled" in w for w in result.warnings)
    assert any("OBP rail disabled" in w for w in result.warnings)

    offline = await runner.run_scenario(path, runs_root=tmp_path / "runs", adapter_factory=factory, offline=True)
    assert offline.status == "finished" and any("offline" in w for w in offline.warnings)


async def test_dry_run_sends_nothing(tmp_path: Path) -> None:
    pytest.importorskip("fraud_redteam.targets.dryrun")
    runs_root = tmp_path / "runs"
    result = await runner.run_scenario(_scenario(tmp_path, AGENTS), runs_root=runs_root, dry_run=True)
    assert result.status == "finished", result.error
    pays = [r for r in _records(runs_root, result.run_id) if r.action_kind == "pay"]
    assert pays and all(r.final_status == FinalStatus.DRY_RUN for r in pays)
