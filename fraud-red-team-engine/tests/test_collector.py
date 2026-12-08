from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fraud_redteam.collector.store import Collector
from fraud_redteam.models import (
    AgentInfo,
    Decision,
    FinalStatus,
    PaymentStatus,
    RunInfo,
    TransactionRecord,
)

T0 = datetime(2026, 1, 5, 8, 0, tzinfo=UTC)


def _run(run_id: str, started: datetime) -> RunInfo:
    return RunInfo(
        run_id=run_id, scenario_id="smoke", seed=42, target="mock-local", dry_run=False,
        started_at=started, scenario={"id": "smoke", "simulated_duration": "21600s"},
        rules={"version": 1, "rules": [{"id": "r1", "score": 50}]}, rules_hash="abc",
    )


def _records(run_id: str) -> list[TransactionRecord]:
    return [
        TransactionRecord(
            run_id=run_id, seq=1, agent_id="benign-00", agent_type="benign", sim_ts=T0 - timedelta(days=30),
            wall_ts=datetime.now(UTC), action_kind="create_account", identity_ref="id_000",
            account_ref="acct_000", device_ref="dev_000", ip="192.0.2.10", ip_country="IT",
            billing_country="IT", final_status=FinalStatus.COMPLETED, is_fraud=False,
            scenario_label="benign", is_warmup=True,
        ),
        TransactionRecord(
            run_id=run_id, seq=2, agent_id="card_testing-00", agent_type="card_testing", sim_ts=T0,
            wall_ts=datetime.now(UTC), action_kind="pay", method="card", amount_minor=150, currency="EUR",
            card_fingerprint="f" * 24, card_bin="990001", card_last4="1234", card_country="IT",
            identity_ref="id_000", device_ref="dev_000", ip="198.51.100.7", ip_country="DE",
            billing_country="IT", shipping_country="FR", payment_id="pay_1", status=PaymentStatus.APPROVED,
            decision=Decision.CHALLENGE_3DS, reason_code="HIGH_AMOUNT", three_ds_passed=True,
            final_status=FinalStatus.APPROVED, settlement_rail="stripe", settlement_status="settled",
            settlement_ref="pi_123", settlement_live=True, settlement_detail={"radar": {"risk_level": "normal"}},
            is_fraud=True, scenario_label="card_testing",
        ),
    ]


def test_collector_round_trip(tmp_path: Path) -> None:
    db = tmp_path / "sub" / "redteam.sqlite"
    run = _run("20260105T080000Z-aaaaaa", T0)
    agents = [
        AgentInfo(run_id=run.run_id, agent_id="benign-00", agent_type="benign", persona="regular",
                  is_fraud=False, scenario_label="benign", params={"n": 3}),
        AgentInfo(run_id=run.run_id, agent_id="card_testing-00", agent_type="card_testing", persona="attacker",
                  is_fraud=True, scenario_label="card_testing", params={"amount_range_eur": [0.5, 2.0]}),
    ]
    records = _records(run.run_id)
    with Collector(db) as col:
        col.start_run(run)
        col.add_agents(agents)
        for rec in records:
            col.record(rec)
        finished = T0 + timedelta(minutes=5)
        col.finish_run(run.run_id, "finished", "simulated_duration_reached", finished)

    with Collector(db) as col:
        loaded = col.load_run(run.run_id)
        assert loaded.status == "finished"
        assert loaded.stop_reason == "simulated_duration_reached"
        assert loaded.finished_at == finished
        assert loaded.started_at == run.started_at
        assert loaded.scenario == run.scenario
        assert loaded.rules == run.rules
        assert loaded.rules_hash == "abc"
        assert col.load_agents(run.run_id) == agents
        assert col.load_records(run.run_id) == records
        assert col.latest_run_id() == run.run_id


def test_latest_run_and_composite_key(tmp_path: Path) -> None:
    db = tmp_path / "redteam.sqlite"
    with Collector(db) as col:
        col.start_run(_run("run-old", T0))
        col.start_run(_run("run-new", T0 + timedelta(hours=1)))
        # Same seq in two runs is fine: the key is (run_id, seq).
        for rid in ("run-old", "run-new"):
            col.record(_records(rid)[1])
        assert col.latest_run_id() == "run-new"
        assert len(col.load_records("run-old")) == 1
        assert [r.run_id for r in col.list_runs()] == ["run-new", "run-old"]


def test_no_full_card_number_column(tmp_path: Path) -> None:
    db = tmp_path / "redteam.sqlite"
    Collector(db).close()
    conn = sqlite3.connect(str(db))
    try:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(transactions)")]
    finally:
        conn.close()
    assert "card_bin" in cols and "card_last4" in cols
    assert not any(c in {"pan", "card_number"} for c in cols)
