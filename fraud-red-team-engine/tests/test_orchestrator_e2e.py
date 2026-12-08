"""End to end against the real in-process mock checkout (skipped until its modules exist)."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from fraud_redteam.collector.store import Collector
from fraud_redteam.models import FinalStatus

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SMOKE = PROJECT_ROOT / "config" / "scenarios" / "smoke.yaml"


@pytest.fixture(autouse=True)
def _project_cwd(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(PROJECT_ROOT)


def _offline_copy(src: Path, tmp_path: Path) -> Path:
    """Same scenario with live settlement forced off: tests never call Stripe or OBP."""
    with open(src, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    data["settlement"] = {"stripe": {"enabled": False}, "obp": {"enabled": False}}
    rules = Path(data.get("fraud_rules", "config/fraud_rules.yaml"))
    data["fraud_rules"] = (rules if rules.is_absolute() else PROJECT_ROOT / rules).as_posix()
    out = tmp_path / src.name
    out.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return out


async def test_smoke_scenario_against_real_mock(tmp_path: Path) -> None:
    pytest.importorskip("fraud_redteam.mock_checkout.app")
    pytest.importorskip("fraud_redteam.targets.mock")
    if not SMOKE.exists():
        pytest.skip("config/scenarios/smoke.yaml not available yet")
    from fraud_redteam.orchestrator.runner import run_scenario

    runs_root = tmp_path / "runs"
    result = await run_scenario(_offline_copy(SMOKE, tmp_path), runs_root=runs_root)
    assert result.status in {"finished", "truncated"}, result.error
    with Collector(runs_root / "redteam.sqlite") as col:
        records = col.load_records(result.run_id)
    pays = [r for r in records if r.action_kind == "pay"]
    assert pays, "the smoke scenario produced no payments"
    assert any(r.is_fraud for r in pays) and any(not r.is_fraud for r in pays)
    assert all(r.final_status != FinalStatus.DRY_RUN for r in pays)
    errors = [r for r in pays if r.final_status == FinalStatus.ERROR]
    assert len(errors) < len(pays), "every payment failed against the real mock"
    assert result.metrics is not None and result.metrics.n_payments > 0
    audit = (result.run_dir / "audit.jsonl").read_text(encoding="utf-8")
    assert "target_reset" in audit
