from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from fraud_redteam.cli import app
from fraud_redteam.safety import RunControl

PROJECT_ROOT = Path(__file__).resolve().parents[1]
cli = CliRunner()


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(PROJECT_ROOT)
    # Keep the developer's .env out of the test process.
    monkeypatch.setattr("dotenv.load_dotenv", lambda *a, **k: False)


def test_help_lists_commands() -> None:
    result = cli.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in ("run", "report", "compare", "stop", "serve", "stripe-check", "obp-check", "agents"):
        assert command in result.output


def test_stop_writes_sentinel(tmp_path: Path) -> None:
    RunControl(tmp_path / "20260105T080000Z-abcdef", max_transactions=1, max_wall_clock_s=10, max_llm_calls=0)
    result = cli.invoke(app, ["stop", "--runs-root", str(tmp_path)])
    assert result.exit_code == 0
    assert "20260105T080000Z-abcdef" in result.output
    assert (tmp_path / "20260105T080000Z-abcdef" / "STOP").exists()


def test_run_refuses_unknown_target(tmp_path: Path) -> None:
    scenario = tmp_path / "bad.yaml"
    scenario.write_text(
        yaml.safe_dump({"id": "bad", "target": "prod-checkout", "agents": [{"type": "card_testing"}]}),
        encoding="utf-8",
    )
    runs_root = tmp_path / "runs"
    result = cli.invoke(app, ["run", str(scenario), "--runs-root", str(runs_root)])
    assert result.exit_code == 3
    assert "TargetNotAllowed" in result.output
    assert not runs_root.exists()


def test_agents_command_lists_types() -> None:
    result = cli.invoke(app, ["agents"])
    assert result.exit_code == 0
