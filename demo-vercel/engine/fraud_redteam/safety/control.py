"""Constraint 4: transaction budget, wall-clock budget, kill switch.

The kill switch is a sentinel file runs/<run_id>/STOP (works on Windows, no signals).
`fraud-redteam stop` writes it for every run that is still marked RUNNING.
"""

from __future__ import annotations

import time
from pathlib import Path

from fraud_redteam.models import StopReason

RUNS_ROOT = Path("runs")


class StopRun(Exception):
    def __init__(self, reason: StopReason, message: str = "") -> None:
        super().__init__(message or reason.value)
        self.reason = reason


class RunControl:
    def __init__(self, run_dir: Path, max_transactions: int, max_wall_clock_s: float, max_llm_calls: int) -> None:
        self.run_dir = run_dir
        self.max_transactions = max_transactions
        self.max_wall_clock_s = max_wall_clock_s
        self.max_llm_calls = max_llm_calls
        self.transactions = 0
        self.llm_calls = 0
        self._t0 = time.monotonic()
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "RUNNING").write_text("running", encoding="utf-8")

    @property
    def stop_file(self) -> Path:
        return self.run_dir / "STOP"

    def check(self) -> None:
        """Call before every outbound request."""
        if self.stop_file.exists():
            raise StopRun(StopReason.KILL_SWITCH, "kill switch file found")
        if time.monotonic() - self._t0 > self.max_wall_clock_s:
            raise StopRun(StopReason.WALL_CLOCK)
        if self.transactions >= self.max_transactions:
            raise StopRun(StopReason.BUDGET)

    def consume_transaction(self) -> None:
        self.transactions += 1

    def consume_llm_call(self) -> None:
        self.check()
        if self.llm_calls >= self.max_llm_calls:
            raise StopRun(StopReason.BUDGET, "LLM call budget exhausted")
        self.llm_calls += 1

    def elapsed(self) -> float:
        return time.monotonic() - self._t0

    def finish(self) -> None:
        (self.run_dir / "RUNNING").unlink(missing_ok=True)


def request_stop(run_id: str | None = None, runs_root: Path = RUNS_ROOT) -> list[str]:
    """Write the STOP sentinel for one run, or for every run still running."""
    targets = [runs_root / run_id] if run_id else [p.parent for p in runs_root.glob("*/RUNNING")]
    stopped = []
    for run_dir in targets:
        if run_dir.is_dir():
            (run_dir / "STOP").write_text("stop", encoding="utf-8")
            stopped.append(run_dir.name)
    return stopped
