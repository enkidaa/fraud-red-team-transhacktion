"""Collector: every transaction with its ground truth, in SQLite (schema portable to Postgres).

The ground truth stored here never reaches the target: the orchestrator only sends wire models.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any

from fraud_redteam.models import AgentInfo, RunInfo, TransactionRecord

SCHEMA_PATH = Path(__file__).with_name("schema.sql")

# TransactionRecord fields stored 1:1 in a column of the same name.
_TX_COLUMNS: tuple[str, ...] = (
    "run_id", "seq", "agent_id", "agent_type", "sim_ts", "wall_ts", "action_kind", "method",
    "amount_minor", "currency", "card_fingerprint", "card_bin", "card_last4", "card_country",
    "bank_account_ref", "identity_ref", "account_ref", "device_ref", "ip", "ip_country",
    "billing_country", "shipping_country", "payment_id", "status", "decision", "reason_code",
    "three_ds_passed", "final_status", "settlement_rail", "settlement_status", "settlement_ref",
    "settlement_live", "is_fraud", "scenario_label", "is_warmup",
)
_TX_ALL_COLUMNS: tuple[str, ...] = (*_TX_COLUMNS, "settlement_detail_json")
_COMMIT_EVERY = 50


def _ts(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _json(value: Any) -> str:
    return json.dumps(value, default=str, ensure_ascii=False, sort_keys=True)


class Collector:
    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        with open(SCHEMA_PATH, encoding="utf-8") as fh:
            self._conn.executescript(fh.read())
        self._pending = 0

    # -- writes -------------------------------------------------------------

    def start_run(self, run: RunInfo) -> None:
        self._conn.execute(
            "INSERT INTO runs (run_id, scenario_id, seed, target, dry_run, status, started_at, finished_at,"
            " stop_reason, scenario_json, rules_json, rules_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                run.run_id, run.scenario_id, run.seed, run.target, run.dry_run, run.status,
                _ts(run.started_at), _ts(run.finished_at), run.stop_reason,
                _json(run.scenario), _json(run.rules), run.rules_hash,
            ),
        )
        self._conn.commit()

    def add_agents(self, agents: list[AgentInfo]) -> None:
        self._conn.executemany(
            "INSERT INTO agents (run_id, agent_id, agent_type, persona, is_fraud, scenario_label, params_json)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (a.run_id, a.agent_id, a.agent_type, a.persona, a.is_fraud, a.scenario_label, _json(a.params))
                for a in agents
            ],
        )
        self._conn.commit()

    def record(self, rec: TransactionRecord) -> None:
        data = rec.model_dump(mode="json")
        values = [data[c] for c in _TX_COLUMNS] + [_json(rec.settlement_detail)]
        placeholders = ", ".join("?" for _ in _TX_ALL_COLUMNS)
        self._conn.execute(
            f"INSERT INTO transactions ({', '.join(_TX_ALL_COLUMNS)}) VALUES ({placeholders})", values
        )
        self._pending += 1
        if self._pending >= _COMMIT_EVERY:
            self.commit()

    def finish_run(self, run_id: str, status: str, stop_reason: str | None, finished_at: datetime) -> None:
        self._conn.execute(
            "UPDATE runs SET status = ?, stop_reason = ?, finished_at = ? WHERE run_id = ?",
            (status, stop_reason, _ts(finished_at), run_id),
        )
        self.commit()

    def commit(self) -> None:
        self._conn.commit()
        self._pending = 0

    def close(self) -> None:
        self.commit()
        self._conn.close()

    def __enter__(self) -> Collector:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- reads --------------------------------------------------------------

    def load_run(self, run_id: str) -> RunInfo:
        row = self._conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        if row is None:
            raise KeyError(f"run {run_id!r} not found in {self.db_path}")
        return RunInfo(
            run_id=row["run_id"],
            scenario_id=row["scenario_id"],
            seed=row["seed"],
            target=row["target"],
            dry_run=bool(row["dry_run"]),
            status=row["status"],
            started_at=row["started_at"],
            finished_at=row["finished_at"],
            stop_reason=row["stop_reason"],
            scenario=json.loads(row["scenario_json"]),
            rules=json.loads(row["rules_json"]),
            rules_hash=row["rules_hash"],
        )

    def load_agents(self, run_id: str) -> list[AgentInfo]:
        rows = self._conn.execute(
            "SELECT * FROM agents WHERE run_id = ? ORDER BY agent_id", (run_id,)
        ).fetchall()
        return [
            AgentInfo(
                run_id=r["run_id"], agent_id=r["agent_id"], agent_type=r["agent_type"], persona=r["persona"],
                is_fraud=bool(r["is_fraud"]), scenario_label=r["scenario_label"], params=json.loads(r["params_json"]),
            )
            for r in rows
        ]

    def load_records(self, run_id: str) -> list[TransactionRecord]:
        self.commit()
        rows = self._conn.execute(
            "SELECT * FROM transactions WHERE run_id = ? ORDER BY seq", (run_id,)
        ).fetchall()
        records = []
        for r in rows:
            data: dict[str, Any] = {c: r[c] for c in _TX_COLUMNS}
            for flag in ("settlement_live", "is_fraud", "is_warmup"):
                data[flag] = bool(data[flag])
            if data["three_ds_passed"] is not None:
                data["three_ds_passed"] = bool(data["three_ds_passed"])
            data["settlement_detail"] = json.loads(r["settlement_detail_json"])
            records.append(TransactionRecord.model_validate(data))
        return records

    def latest_run_id(self) -> str | None:
        row = self._conn.execute(
            "SELECT run_id FROM runs ORDER BY started_at DESC, run_id DESC LIMIT 1"
        ).fetchone()
        return row["run_id"] if row else None

    def list_runs(self, limit: int = 20) -> list[RunInfo]:
        rows = self._conn.execute(
            "SELECT run_id FROM runs ORDER BY started_at DESC, run_id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [self.load_run(r["run_id"]) for r in rows]
