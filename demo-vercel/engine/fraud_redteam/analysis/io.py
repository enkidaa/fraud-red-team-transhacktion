"""Load transaction records from JSONL (fixtures, exports) and derive AgentInfo rows."""

from __future__ import annotations

from pathlib import Path

from fraud_redteam.models import AgentInfo, TransactionRecord


def load_records(path: Path | str) -> list[TransactionRecord]:
    records: list[TransactionRecord] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                records.append(TransactionRecord.model_validate_json(line))
    return records


def agents_from_records(
    records: list[TransactionRecord], personas: dict[str, str] | None = None
) -> list[AgentInfo]:
    """One AgentInfo per agent seen in the records; persona defaults to the agent type."""
    personas = personas or {}
    seen: dict[str, AgentInfo] = {}
    for r in sorted(records, key=lambda r: r.seq):
        if r.agent_id not in seen:
            seen[r.agent_id] = AgentInfo(
                run_id=r.run_id,
                agent_id=r.agent_id,
                agent_type=r.agent_type,
                persona=personas.get(r.agent_id, r.agent_type),
                is_fraud=r.is_fraud,
                scenario_label=r.scenario_label,
            )
    return list(seen.values())
