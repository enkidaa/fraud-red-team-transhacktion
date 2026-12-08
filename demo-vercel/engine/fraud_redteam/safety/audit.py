"""Constraint 5: append-only audit log of every request, response and decision."""

from __future__ import annotations

import json
import re
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_PAN_RE = re.compile(r"(?<!\d)\d{12,19}(?!\d)")
_KEY_RE = re.compile(r"\b(sk|rk|pk)_(test|live)_[0-9A-Za-z]{8,}")
# DirectLogin credentials, quoted or not, wherever they appear in a header or message:
# username="u", password="p", consumer_key="k" / token="t"
_DIRECTLOGIN_RE = re.compile(r'\b(password|token|consumer_key)(\s*=\s*)("?)[^",\s]*("?)', re.I)


def redact(value: Any) -> Any:
    """Remove anything that looks like a card number or a secret, recursively."""
    if isinstance(value, str):
        value = _PAN_RE.sub("[REDACTED_PAN]", value)
        value = _KEY_RE.sub(lambda m: f"{m.group(1)}_{m.group(2)}_[REDACTED]", value)
        return _DIRECTLOGIN_RE.sub(r"\1\2\3[REDACTED]\4", value)
    if isinstance(value, dict):
        return {
            k: ("[REDACTED]" if str(k).lower() in {"pan", "password", "authorization", "token", "cvc", "directlogin"} else redact(v))
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    return value


class AuditLog:
    def __init__(self, path: Path, run_id: str, scenario_id: str) -> None:
        self.path = path
        self.run_id = run_id
        self.scenario_id = scenario_id
        self._seq = 0
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)

    def write(
        self,
        event_type: str,
        *,
        agent_id: str | None = None,
        sim_ts: datetime | None = None,
        request: Any = None,
        response: Any = None,
        decision: str | None = None,
        safety: dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> int:
        with self._lock:
            self._seq += 1
            entry = {
                "seq": self._seq,
                "run_id": self.run_id,
                "scenario": self.scenario_id,
                "wall_ts": datetime.now(UTC).isoformat(),
                "sim_ts": sim_ts.isoformat() if sim_ts else None,
                "agent_id": agent_id,
                "event_type": event_type,
                "request": redact(request),
                "response": redact(response),
                "decision": decision,
                "safety": safety or {},
                **(redact(extra) if extra else {}),
            }
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, default=str, ensure_ascii=False) + "\n")
            return self._seq
