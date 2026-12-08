"""Orchestrator: runs one scenario end to end.

preflight -> allowlist check -> settlement rails -> target (behind GuardedTarget) -> agents ->
bootstrap accounts -> deterministic discrete-event loop -> collector -> report.

The loop is sequential on purpose (one event at a time, awaits included): the same seed
produces the same sequence of requests and outcomes.
"""

from __future__ import annotations

import heapq
import itertools
import logging
import secrets
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from pydantic import BaseModel

from fraud_redteam.agents.base import Agent, AgentContext
from fraud_redteam.collector.store import Collector
from fraud_redteam.agentic import human_session_seconds
from fraud_redteam.models import (
    BLOCKED_BY_ENGINE,
    EXCLUDED_FROM_METRICS,
    AccountCreateRequest,
    AgentInfo,
    AgentSpec,
    BankAccount,
    BankPayload,
    CardPayload,
    Comparison,
    CreateAccount,
    Decision,
    Device,
    FinalStatus,
    GroundTruth,
    HistoryItem,
    Identity,
    MetricSet,
    Observation,
    Outcome,
    Pay,
    PaymentRequest,
    PaymentResponse,
    PaymentStatus,
    Report,
    RunInfo,
    ScenarioConfig,
    ScheduledAction,
    SimIP,
    StopReason,
    TestCard,
    ThreeDSResult,
    TransactionRecord,
)
from fraud_redteam.orchestrator.scenario import (
    load_agent_registry,
    load_rules,
    load_scenario,
    resolve_rules_path,
    scenario_snapshot,
)
from fraud_redteam.orchestrator.settlement_setup import build_settlement
from fraud_redteam.safety.allowlist import (
    DEFAULT_CONFIG_PATH,
    SafetyConfig,
    TargetEntry,
    TargetNotAllowed,
    build_client,
    check_target,
    load_safety_config,
)
from fraud_redteam.safety.audit import AuditLog, redact
from fraud_redteam.safety.control import RunControl, StopRun
from fraud_redteam.safety.guard import GuardedTarget
from fraud_redteam.safety.preflight import preflight
from fraud_redteam.safety.testdata import NonTestData
from fraud_redteam.settlement.base import SettlementRouter
from fraud_redteam.simulation.resources import ResourceFactory
from fraud_redteam.simulation.rng import substream
from fraud_redteam.targets.base import TargetAdapter

log = logging.getLogger(__name__)

HISTORY_LEN = 20
DB_NAME = "redteam.sqlite"

# Test hook: builds the adapter instead of the mock checkout (receives the settlement router).
AdapterFactory = Callable[[SettlementRouter], TargetAdapter]

_STATUS_MAP: dict[PaymentStatus, FinalStatus] = {
    PaymentStatus.APPROVED: FinalStatus.APPROVED,
    PaymentStatus.DECLINED: FinalStatus.DECLINED,
    PaymentStatus.IN_REVIEW: FinalStatus.HELD_FOR_REVIEW,
    PaymentStatus.CHALLENGE_FAILED: FinalStatus.CHALLENGE_FAILED,
    PaymentStatus.ISSUER_DECLINED: FinalStatus.ISSUER_DECLINED,
    PaymentStatus.RAIL_DECLINED: FinalStatus.RAIL_DECLINED,
    PaymentStatus.ERROR: FinalStatus.ERROR,
    PaymentStatus.CHALLENGE_REQUIRED: FinalStatus.ERROR,  # challenge never completed
}


class RunResult(BaseModel):
    run_id: str
    run_dir: Path
    status: str  # finished | truncated | failed
    stop_reason: str | None = None
    report_paths: dict[str, Path] = {}
    expectations_passed: bool | None = None
    expectation_failures: list[str] = []
    metrics: MetricSet | None = None
    n_records: int = 0
    warnings: list[str] = []
    error: str | None = None


def _short_error(exc: BaseException) -> str:
    return f"{type(exc).__name__}: {redact(str(exc))[:300]}"


def _aware(ts: datetime) -> datetime:
    return ts if ts.tzinfo is not None else ts.replace(tzinfo=UTC)


class _AgentState:
    def __init__(self, index: int, agent: Agent, spec: AgentSpec, max_attempts: int) -> None:
        self.index = index
        self.agent = agent
        self.spec = spec
        self.max_attempts = max_attempts
        self.attempts = 0
        self.approved_minor = 0
        self.history: deque[HistoryItem] = deque(maxlen=HISTORY_LEN)
        res = agent.resources
        self.identities: dict[str, Identity] = {i.ref: i for i in res.identities}
        self.cards: dict[str, TestCard] = {c.ref: c for c in res.cards}
        self.devices: dict[str, Device] = {d.ref: d for d in res.devices}
        self.ips: dict[str, SimIP] = {i.ref: i for i in res.ips}
        self.banks: dict[str, BankAccount] = {b.ref: b for b in res.bank_accounts}
        # account_ref -> account id at the target (None until created there)
        self.accounts: dict[str, str | None] = {a.ref: None for a in res.accounts}

    @property
    def attempts_left(self) -> int:
        return max(0, self.max_attempts - self.attempts)


class _Run:
    """State of one run while the event loop executes."""

    def __init__(
        self,
        *,
        run_id: str,
        scenario: ScenarioConfig,
        cfg: SafetyConfig,
        guarded: GuardedTarget,
        collector: Collector,
        audit: AuditLog,
        control: RunControl,
        dry_run: bool,
        warn: Callable[[str], None],
    ) -> None:
        self.run_id = run_id
        self.scenario = scenario
        self.cfg = cfg
        self.guarded = guarded
        self.collector = collector
        self.audit = audit
        self.control = control
        self.dry_run = dry_run
        self.warn = warn
        self.seed = scenario.seed
        self.start = _aware(scenario.simulated_start)
        self.end = self.start + scenario.simulated_duration
        self._seq = itertools.count(1)
        self._push = itertools.count()
        self.states: list[_AgentState] = []
        self.n_records = 0
        self.llm_clients: list[httpx.AsyncClient] = []

    # -- setup --------------------------------------------------------------

    def _llm_client_factory(self, kind: str) -> httpx.AsyncClient:
        if kind != "llm":
            raise TargetNotAllowed(f"agents may only build 'llm' clients, not {kind!r}")
        client = build_client(self.cfg, "llm")
        self.llm_clients.append(client)
        return client

    def _audit_hook(self, agent_id: str) -> Callable[[str, dict[str, Any]], None]:
        def hook(event_type: str, payload: dict[str, Any]) -> None:
            self.audit.write(event_type, agent_id=agent_id, extra={"payload": payload})

        return hook

    def build_agents(self, registry: dict[str, type]) -> list[AgentInfo]:
        factory = ResourceFactory(self.seed)
        per_type: dict[str, int] = {}
        infos: list[AgentInfo] = []
        for spec in self.scenario.agents:
            cls: type[Agent] = registry[spec.type]
            raw = dict(spec.params)
            label = str(raw.get("scenario_label", spec.type))
            if "scenario_label" not in cls.params_model.model_fields:
                raw.pop("scenario_label", None)
            params = cls.params_model.model_validate(raw)
            for _ in range(spec.count):
                n = per_type.get(spec.type, 0)
                per_type[spec.type] = n + 1
                agent_id = f"{spec.type}-{n:02d}"
                resources = factory.build(agent_id, cls.resource_request(params))
                p3ds = getattr(params, "three_ds_pass_probability", None)
                if p3ds is None:
                    p3ds = (
                        self.scenario.three_ds.pass_probability_fraud
                        if cls.is_fraud
                        else self.scenario.three_ds.pass_probability_legit
                    )
                max_attempts = getattr(params, "max_attempts", None) or self.scenario.budget.max_transactions
                ctx = AgentContext(
                    run_id=self.run_id,
                    seed=self.seed,
                    simulated_start=self.start,
                    simulated_end=self.end,
                    http_client_factory=self._llm_client_factory,
                    llm_budget_hook=self.control.consume_llm_call,
                    audit_hook=self._audit_hook(agent_id),
                )
                agent = cls(
                    agent_id, params, resources, ctx, label, int(max_attempts),
                    substream(self.seed, agent_id, "behaviour"), float(p3ds),
                )
                self.states.append(_AgentState(len(self.states), agent, spec, int(max_attempts)))
                infos.append(
                    AgentInfo(
                        run_id=self.run_id, agent_id=agent_id, agent_type=cls.type_name, persona=cls.persona,
                        is_fraud=cls.is_fraud, scenario_label=label, params=params.model_dump(mode="json"),
                    )
                )
        return infos

    def _record(self, rec: TransactionRecord) -> None:
        self.collector.record(rec)
        self.n_records += 1

    # -- bootstrap ----------------------------------------------------------

    async def bootstrap(self) -> None:
        """Create every pre-existing merchant account at the target, backdated by its age."""
        for st in self.states:
            agent = st.agent
            if agent.resources.accounts and (not st.devices or not st.ips):
                self.warn(f"agent {agent.id}: accounts requested without a device or IP, skipped")
                continue
            for acct in agent.resources.accounts:
                identity = st.identities.get(acct.identity_ref)
                if identity is None:
                    self.warn(f"agent {agent.id}: account {acct.ref} has unknown identity, skipped")
                    continue
                device = agent.resources.devices[0]
                ip = agent.resources.ips[0]
                ts = self.start - timedelta(days=acct.age_days)
                req = AccountCreateRequest(
                    email=identity.email, name=identity.name, country=identity.country,
                    device_id=device.device_id, ip=ip.ip, ip_country=ip.country, timestamp=ts,
                )
                seq = next(self._seq)
                error: str | None = None
                try:
                    resp = await self.guarded.create_account(req, agent_id=agent.id)
                    acct.target_account_id = resp.account_id
                    st.accounts[acct.ref] = resp.account_id
                except (StopRun, TargetNotAllowed):
                    raise
                except Exception as exc:  # noqa: BLE001 - a failed account must not end the run
                    error = _short_error(exc)
                    self.audit.write("bootstrap_error", agent_id=agent.id, sim_ts=ts, extra={"error": error})
                final = FinalStatus.FAILED if error else (FinalStatus.DRY_RUN if self.dry_run else FinalStatus.COMPLETED)
                self._record(
                    TransactionRecord(
                        run_id=self.run_id, seq=seq, agent_id=agent.id, agent_type=agent.type_name,
                        sim_ts=ts, wall_ts=datetime.now(UTC), action_kind="create_account",
                        identity_ref=f"{agent.id}:{identity.ref}", account_ref=f"{agent.id}:{acct.ref}", device_ref=device.device_id,
                        ip=ip.ip, ip_country=ip.country, billing_country=identity.country,
                        final_status=final, is_fraud=agent.ground_truth.is_fraud,
                        scenario_label=agent.ground_truth.scenario, is_warmup=True,
                    )
                )

    # -- event loop ---------------------------------------------------------

    async def _schedule(self, heap: list[tuple[Any, ...]], st: _AgentState, obs: Observation) -> None:
        if st.attempts_left <= 0:
            return
        try:
            sa = await st.agent.next_action(obs)
        except StopRun:
            raise
        except Exception as exc:  # noqa: BLE001 - a broken agent stops, the run goes on
            msg = f"agent {st.agent.id} raised in next_action and was stopped: {_short_error(exc)}"
            self.warn(msg)
            self.audit.write("agent_error", agent_id=st.agent.id, sim_ts=obs.now, extra={"error": msg})
            return
        if sa is None:
            return
        at = max(_aware(sa.at), obs.now)
        heapq.heappush(heap, (at, next(self._push), st.index, sa))

    async def loop(self) -> StopReason:
        heap: list[tuple[Any, ...]] = []
        for st in self.states:
            now = self.start + st.spec.start_offset
            await self._schedule(heap, st, Observation(now=now, attempts_left=st.attempts_left))
        while heap:
            at, _, index, sa = heapq.heappop(heap)
            if at > self.end:
                return StopReason.DURATION
            self.control.check()
            st = self.states[index]
            outcome = await self._execute(st, sa, at)
            st.attempts += 1
            item = HistoryItem(at=at, action=sa.action, outcome=outcome)
            st.history.append(item)
            obs = Observation(
                now=at, last=item, history=list(st.history),
                attempts_left=st.attempts_left, approved_amount_minor=st.approved_minor,
            )
            await self._schedule(heap, st, obs)
        return StopReason.FINISHED

    def notify_stop(self, reason: StopReason) -> None:
        for st in self.states:
            try:
                st.agent.on_stop(reason)
            except Exception as exc:  # noqa: BLE001
                self.warn(f"agent {st.agent.id} on_stop failed: {_short_error(exc)}")

    # -- actions ------------------------------------------------------------

    def _validate(self, st: _AgentState, action: Pay | CreateAccount) -> str | None:
        """The closed action space: every reference must point into the agent's own pool."""
        if action.identity_ref not in st.identities:
            return f"identity_ref {action.identity_ref!r} is not in the agent's pool"
        if action.device_ref not in st.devices:
            return f"device_ref {action.device_ref!r} is not in the agent's pool"
        if action.ip_ref not in st.ips:
            return f"ip_ref {action.ip_ref!r} is not in the agent's pool"
        if isinstance(action, CreateAccount):
            if action.account_ref in st.accounts:
                return f"account_ref {action.account_ref!r} already exists"
            return None
        if action.method == "card":
            if not action.card_ref or action.card_ref not in st.cards:
                return f"card_ref {action.card_ref!r} is not in the agent's pool"
            if action.bank_ref is not None:
                return "bank_ref given for a card payment"
        else:
            if not action.bank_ref or action.bank_ref not in st.banks:
                return f"bank_ref {action.bank_ref!r} is not in the agent's pool"
            if action.card_ref is not None:
                return "card_ref given for a bank transfer"
        if action.account_ref is not None and action.account_ref not in st.accounts:
            return f"account_ref {action.account_ref!r} is not in the agent's pool"
        return None

    async def _execute(self, st: _AgentState, sa: ScheduledAction, at: datetime) -> Outcome:
        action = sa.action
        problem = self._validate(st, action)
        if problem is not None:
            self.audit.write(
                "action_rejected", agent_id=st.agent.id, sim_ts=at,
                request=action.model_dump(mode="json"), safety={"closed_action_space": problem},
            )
            return Outcome(
                action_kind=action.kind, ok=False, final_status=FinalStatus.FAILED,
                error=f"action_rejected: {problem}",
            )
        gt = sa.label_override or st.agent.ground_truth
        if isinstance(action, CreateAccount):
            return await self._create_account(st, action, at, gt)
        return await self._pay(st, action, at, gt)

    async def _create_account(self, st: _AgentState, action: CreateAccount, at: datetime, gt: GroundTruth) -> Outcome:
        identity = st.identities[action.identity_ref]
        device = st.devices[action.device_ref]
        ip = st.ips[action.ip_ref]
        req = AccountCreateRequest(
            email=identity.email, name=identity.name, country=identity.country,
            device_id=device.device_id, ip=ip.ip, ip_country=ip.country, timestamp=at,
        )
        seq = next(self._seq)
        error: str | None = None
        try:
            resp = await self.guarded.create_account(req, agent_id=st.agent.id)
            st.accounts[action.account_ref] = resp.account_id
        except (StopRun, TargetNotAllowed):
            raise
        except Exception as exc:  # noqa: BLE001
            error = _short_error(exc)
            self.audit.write("target_error", agent_id=st.agent.id, sim_ts=at, extra={"error": error})
        final = FinalStatus.FAILED if error else (FinalStatus.DRY_RUN if self.dry_run else FinalStatus.COMPLETED)
        self._record(
            TransactionRecord(
                run_id=self.run_id, seq=seq, agent_id=st.agent.id, agent_type=st.agent.type_name,
                sim_ts=at, wall_ts=datetime.now(UTC), action_kind="create_account",
                identity_ref=f"{st.agent.id}:{identity.ref}", account_ref=f"{st.agent.id}:{action.account_ref}", device_ref=device.device_id,
                ip=ip.ip, ip_country=ip.country, billing_country=identity.country,
                final_status=final, is_fraud=gt.is_fraud, scenario_label=gt.scenario,
            )
        )
        return Outcome(
            action_kind="create_account", ok=error is None, final_status=final,
            account_ref=action.account_ref, error=error,
        )

    async def _pay(self, st: _AgentState, action: Pay, at: datetime, gt: GroundTruth) -> Outcome:
        agent = st.agent
        identity = st.identities[action.identity_ref]
        device = st.devices[action.device_ref]
        ip = st.ips[action.ip_ref]
        card = st.cards[action.card_ref] if action.method == "card" and action.card_ref else None
        bank = st.banks[action.bank_ref] if action.method == "bank_transfer" and action.bank_ref else None
        shipping = (
            identity.address.model_copy(update={"country": action.shipping_country})
            if action.shipping_country
            else identity.address
        )
        seq = next(self._seq)
        req = PaymentRequest(
            idempotency_key=f"{self.run_id}-{seq}",
            amount_minor=action.amount_minor,
            currency=action.currency,
            method=action.method,
            card=CardPayload(pan=card.pan, exp_month=card.exp_month, exp_year=card.exp_year) if card else None,
            bank=BankPayload(account_number=bank.account_number, country=bank.country) if bank else None,
            account_id=st.accounts.get(action.account_ref) if action.account_ref else None,
            email=identity.email,
            device_id=device.device_id,
            ip=ip.ip,
            ip_country=ip.country,
            billing_address=identity.address,
            shipping_address=shipping,
            timestamp=at,
            actor=action.actor,
            session_seconds=(
                action.session_seconds
                if action.session_seconds is not None
                else human_session_seconds(f"{self.seed}-{seq}")  # not run_id: same seed, same requests
            ),
            mandate=action.mandate,
            merchant_id=action.merchant_id,
        )

        initial: PaymentResponse | None = None
        final_resp: PaymentResponse | None = None
        three_ds_passed: bool | None = None
        error: str | None = None
        pending_stop: StopRun | None = None
        try:
            initial = await self.guarded.submit_payment(req, agent_id=agent.id)
            final_resp = initial
            if initial.status == PaymentStatus.CHALLENGE_REQUIRED and not self.dry_run:
                if initial.challenge_id and self.guarded.capabilities.three_ds_completion:
                    # The simulator, not the target, decides the 3DS result (ground truth stays here).
                    roll = substream(self.seed, agent.id, "3ds", st.attempts).random()
                    three_ds_passed = roll < agent.three_ds_pass_probability
                    final_resp = await self.guarded.complete_3ds(
                        initial.payment_id,
                        ThreeDSResult(challenge_id=initial.challenge_id, passed=three_ds_passed, timestamp=at),
                        agent_id=agent.id,
                    )
                else:
                    error = "3DS challenge could not be completed on this target"
        except StopRun as exc:
            if initial is None:
                raise
            pending_stop = exc
            error = "run stopped before 3DS completion"
        except TargetNotAllowed:
            raise
        except NonTestData as exc:
            error = f"safety: {exc}"
            self.audit.write("safety_rejected", agent_id=agent.id, sim_ts=at, safety={"error": str(exc)})
        except Exception as exc:  # noqa: BLE001 - a target error is recorded, the run goes on
            error = _short_error(exc)
            self.audit.write("target_error", agent_id=agent.id, sim_ts=at, extra={"error": error})

        if final_resp is None or error:
            final = FinalStatus.ERROR
        elif self.dry_run:
            final = FinalStatus.DRY_RUN
        else:
            final = _STATUS_MAP.get(final_resp.status, FinalStatus.ERROR)
        if final == FinalStatus.APPROVED:
            st.approved_minor += action.amount_minor

        settlement = final_resp.settlement if final_resp else None
        decision: Decision | None = initial.decision if initial else None
        self._record(
            TransactionRecord(
                run_id=self.run_id, seq=seq, agent_id=agent.id, agent_type=agent.type_name,
                sim_ts=at, wall_ts=datetime.now(UTC), action_kind="pay", method=action.method,
                amount_minor=action.amount_minor, currency=action.currency,
                card_fingerprint=card.fingerprint if card else None,
                card_bin=card.bin if card else None,
                card_last4=card.last4 if card else None,
                card_country=card.country if card else None,
                # Global ids in the records: agent-local refs (dev_000, id_000...) repeat across agents.
                bank_account_ref=bank.account_number if bank else None,
                identity_ref=f"{st.agent.id}:{identity.ref}",
                account_ref=f"{st.agent.id}:{action.account_ref}" if action.account_ref else None,
                device_ref=device.device_id,
                ip=ip.ip, ip_country=ip.country,
                billing_country=identity.address.country, shipping_country=shipping.country,
                payment_id=initial.payment_id if initial else None,
                status=final_resp.status if final_resp else None,
                decision=decision,
                reason_code=initial.reason_code if initial else None,
                three_ds_passed=three_ds_passed,
                final_status=final,
                settlement_rail=settlement.rail if settlement else None,
                settlement_status=settlement.status if settlement else None,
                settlement_ref=settlement.ref if settlement else None,
                settlement_live=settlement.live if settlement else False,
                settlement_detail=redact(settlement.detail) if settlement else {},
                is_fraud=gt.is_fraud, scenario_label=gt.scenario,
            )
        )
        if pending_stop is not None:
            raise pending_stop
        return Outcome(
            action_kind="pay", ok=final == FinalStatus.APPROVED, final_status=final,
            payment_id=initial.payment_id if initial else None,
            status=final_resp.status if final_resp else None,
            decision=decision, reason_code=initial.reason_code if initial else None,
            three_ds_passed=three_ds_passed, settlement=settlement,
            account_ref=action.account_ref, error=error,
        )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def new_run_id() -> str:
    """Wall-clock based (not from the seed) and a valid Windows folder name."""
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)


def _make_adapter(
    cfg: SafetyConfig,
    target_name: str,
    entry: TargetEntry,
    router: SettlementRouter,
    *,
    dry_run: bool,
    adapter_factory: AdapterFactory | None,
    clients: list[httpx.AsyncClient],
) -> TargetAdapter:
    if dry_run:
        from fraud_redteam.targets.dryrun import DryRunAdapter

        return DryRunAdapter()
    if adapter_factory is not None:
        return adapter_factory(router)
    from fraud_redteam.targets.mock import MockCheckoutAdapter

    if entry.in_process:
        from fraud_redteam.mock_checkout.app import create_app

        inner = httpx.ASGITransport(app=create_app(router))
        client = build_client(cfg, "target", base_url=entry.base_url, inner=inner)
    else:
        client = build_client(cfg, "target", base_url=entry.base_url)
    clients.append(client)
    return MockCheckoutAdapter(client, name=target_name)


def fallback_metrics(records: list[TransactionRecord]) -> MetricSet:
    """Headline KPIs computed here, used when the reporting module is unavailable."""
    pays = [
        r for r in records
        if r.action_kind == "pay" and not r.is_warmup and r.final_status not in EXCLUDED_FROM_METRICS
    ]
    fraud = [r for r in pays if r.is_fraud]
    legit = [r for r in pays if not r.is_fraud]
    fraud_blocked = sum(r.final_status in BLOCKED_BY_ENGINE for r in fraud)
    legit_blocked = sum(r.final_status in BLOCKED_BY_ENGINE for r in legit)
    fraud_approved = [r for r in fraud if r.final_status == FinalStatus.APPROVED]
    return MetricSet(
        scope="overall",
        n_payments=len(pays),
        n_fraud=len(fraud),
        n_legit=len(legit),
        detection_rate=fraud_blocked / len(fraud) if fraud else None,
        end_to_end_block_rate=(len(fraud) - len(fraud_approved)) / len(fraud) if fraud else None,
        false_positive_rate=legit_blocked / len(legit) if legit else None,
        legit_challenge_rate=sum(r.decision == Decision.CHALLENGE_3DS for r in legit) / len(legit) if legit else None,
        precision=fraud_blocked / (fraud_blocked + legit_blocked) if fraud_blocked + legit_blocked else None,
        fraud_approved_count=len(fraud_approved),
        simulated_loss_minor=sum(r.amount_minor or 0 for r in fraud_approved),
        live_settlements=sum(r.settlement_live for r in records),
    )


async def _aclose_quietly(obj: Any) -> None:
    if obj is None:
        return
    try:
        await obj.aclose()
    except Exception as exc:  # noqa: BLE001
        log.debug("close failed: %s", exc)


async def run_scenario(
    scenario_path: Path,
    *,
    dry_run: bool = False,
    runs_root: Path = Path("runs"),
    target_override: str | None = None,
    safety_config_path: Path = DEFAULT_CONFIG_PATH,
    adapter_factory: AdapterFactory | None = None,
    offline: bool = False,
    rules_override: Path | None = None,
) -> RunResult:
    """Run one scenario. Raises before any I/O on safety violations (live keys, target not allowed).

    offline=True keeps the real mock checkout but settles everything on the simulated rail
    (rehearse a live scenario without spending Stripe / OBP sandbox calls).
    """
    scenario_path = Path(scenario_path)
    runs_root = Path(runs_root)

    # 1. Safety first: nothing below runs if a live key is present or the target is not allowed.
    preflight(extra_paths=[scenario_path])
    cfg = load_safety_config(safety_config_path)
    scenario = load_scenario(scenario_path)
    if target_override:
        scenario = scenario.model_copy(update={"target": target_override})
    if rules_override:
        scenario = scenario.model_copy(update={"fraud_rules": str(Path(rules_override).resolve())})
    entry = check_target(cfg, scenario.target)
    registry, registry_warnings = load_agent_registry()
    unknown = sorted({s.type for s in scenario.agents if s.type not in registry})
    if unknown:
        raise KeyError(f"unknown agent types {unknown}; known: {sorted(registry)}")
    ruleset, rules_hash = load_rules(resolve_rules_path(scenario.fraud_rules, scenario_path))

    # 2. Run directory, audit, budget, collector.
    run_id = new_run_id()
    run_dir = runs_root / run_id
    audit = AuditLog(run_dir / "audit.jsonl", run_id, scenario.id)
    control = RunControl(
        run_dir,
        scenario.budget.max_transactions,
        scenario.budget.max_wall_clock.total_seconds(),
        scenario.budget.max_llm_calls,
    )
    collector = Collector(runs_root / DB_NAME)
    warnings: list[str] = list(registry_warnings)

    def warn(msg: str) -> None:
        msg = redact(msg)
        log.warning(msg)
        warnings.append(msg)
        audit.write("warning", extra={"message": msg})

    for w in registry_warnings:
        audit.write("warning", extra={"message": redact(w)})

    collector.start_run(
        RunInfo(
            run_id=run_id, scenario_id=scenario.id, seed=scenario.seed, target=scenario.target,
            dry_run=dry_run, started_at=datetime.now(UTC), scenario=scenario_snapshot(scenario),
            rules=ruleset, rules_hash=rules_hash,
        )
    )
    audit.write(
        "run_start",
        extra={
            "scenario_file": str(scenario_path), "target": scenario.target, "dry_run": dry_run,
            "seed": scenario.seed, "rules_hash": rules_hash, "budget": scenario_snapshot(scenario)["budget"],
        },
    )

    status = "failed"
    stop_reason: str | None = StopReason.ERROR.value
    error: str | None = None
    clients: list[httpx.AsyncClient] = []
    router: SettlementRouter | None = None
    guarded: GuardedTarget | None = None
    run: _Run | None = None
    try:
        # 3. Settlement rails (live sandbox calls only for an in-process mock, never in dry run).
        uses_router = entry.in_process or adapter_factory is not None
        wants_live = scenario.settlement.stripe.enabled or scenario.settlement.obp.enabled
        if dry_run or offline or not uses_router:
            if wants_live and offline:
                warn("offline: live settlement disabled, every approved payment settles on the simulated rail")
            elif wants_live and not dry_run:
                warn(
                    f"target {scenario.target} runs out of process: settlement is configured on that server "
                    "(fraud-redteam serve --stripe --obp)"
                )
            router = SettlementRouter()
        else:
            router, rail_clients = build_settlement(cfg, scenario.settlement, on_live_call=control.check, warn=warn)
            clients.extend(rail_clients)
            audit.write(
                "settlement_ready",
                extra={"card_rail": getattr(router.card_rail, "name", "simulated"),
                       "bank_rail": getattr(router.bank_rail, "name", "simulated"),
                       "max_live": router.max_live},
            )

        # 4. Target behind the guard: the only object that sends requests.
        adapter = _make_adapter(
            cfg, scenario.target, entry, router, dry_run=dry_run, adapter_factory=adapter_factory, clients=clients
        )
        guarded = GuardedTarget(adapter, control, audit, cfg, dry_run=dry_run)
        loaded_hash = await guarded.reset(run_id, ruleset)
        if loaded_hash != rules_hash:
            if not dry_run:
                raise RuntimeError(f"target loaded ruleset {loaded_hash}, expected {rules_hash}: aborting")
            warn("dry run: target reported a different ruleset hash")

        # 5-7. Agents, bootstrap, event loop.
        run = _Run(
            run_id=run_id, scenario=scenario, cfg=cfg, guarded=guarded, collector=collector,
            audit=audit, control=control, dry_run=dry_run, warn=warn,
        )
        collector.add_agents(run.build_agents(registry))
        try:
            await run.bootstrap()
            reason = await run.loop()
            status = "finished"
        except StopRun as exc:
            reason = exc.reason
            status = "truncated"
            audit.write("run_stopped", extra={"reason": reason.value, "message": str(exc)})
        stop_reason = reason.value
        run.notify_stop(reason)
    except Exception as exc:  # noqa: BLE001 - recorded as a failed run, cleanup below
        status = "failed"
        stop_reason = StopReason.ERROR.value
        error = _short_error(exc)
        log.exception("run %s failed", run_id)
        audit.write("run_failed", extra={"error": error})
    finally:
        control.finish()
        collector.finish_run(run_id, status, stop_reason, datetime.now(UTC))
        await _aclose_quietly(guarded)
        for client in [*clients, *(run.llm_clients if run else [])]:
            await _aclose_quietly(client)
        await _aclose_quietly(router)
        audit.write("run_end", extra={"status": status, "stop_reason": stop_reason})

    # 8. Report (a missing or broken reporting module never loses the run).
    result = RunResult(
        run_id=run_id, run_dir=run_dir, status=status, stop_reason=stop_reason,
        n_records=run.n_records if run else 0, warnings=warnings, error=error,
    )
    try:
        records = collector.load_records(run_id)
        if status != "failed":
            try:
                from fraud_redteam.reporting import build_report, write_report
            except ImportError as exc:
                warn(f"reporting module not available, no report written: {exc}")
            else:
                try:
                    report = build_report(
                        collector.load_run(run_id), records, collector.load_agents(run_id), scenario, ruleset
                    )
                    result.report_paths = dict(write_report(report, run_dir))
                    result.expectations_passed = report.expectations_passed
                    result.expectation_failures = list(report.expectation_failures)
                    result.metrics = report.metrics_overall
                except Exception as exc:  # noqa: BLE001
                    log.exception("report generation failed")
                    warn(f"report generation failed: {_short_error(exc)}")
        if result.metrics is None:
            result.metrics = fallback_metrics(records)
    finally:
        collector.close()
    result.warnings = list(warnings)  # RunResult copied the list at construction
    return result


def _db(runs_root: Path) -> Collector:
    return Collector(Path(runs_root) / DB_NAME)


def rebuild_report(run_id: str | None = None, runs_root: Path = Path("runs")) -> tuple[Report, dict[str, Path]]:
    """Rebuild a run's report from the database (latest run when run_id is None)."""
    from fraud_redteam.reporting import build_report, write_report

    with _db(runs_root) as col:
        rid = run_id or col.latest_run_id()
        if rid is None:
            raise KeyError(f"no runs recorded in {Path(runs_root) / DB_NAME}")
        run = col.load_run(rid)
        records = col.load_records(rid)
        agents = col.load_agents(rid)
    scenario = ScenarioConfig.model_validate(run.scenario)
    report = build_report(run, records, agents, scenario, run.rules)
    return report, dict(write_report(report, Path(runs_root) / rid))


def compare_runs(run_a: str, run_b: str, runs_root: Path = Path("runs")) -> tuple[Comparison, dict[str, Path]]:
    from fraud_redteam.reporting import compare_reports, write_comparison

    report_a, _ = rebuild_report(run_a, runs_root)
    report_b, _ = rebuild_report(run_b, runs_root)
    comparison = compare_reports(report_a, report_b)
    out_dir = Path(runs_root) / f"compare_{run_a}_vs_{run_b}"
    return comparison, dict(write_comparison(comparison, report_a, report_b, out_dir))
