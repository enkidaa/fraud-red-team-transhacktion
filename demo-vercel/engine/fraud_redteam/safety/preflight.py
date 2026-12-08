"""Constraint 2 (keys): refuse to start if any production key is present."""

from __future__ import annotations

import os
import re
from pathlib import Path

LIVE_KEY_RE = re.compile(r"\b(sk|rk|pk)_live_[0-9A-Za-z]+")


class LiveKeyFound(RuntimeError):
    pass


def scan_for_live_keys(paths: list[Path] | None = None, env: dict[str, str] | None = None) -> list[str]:
    """Return where live keys were found (names only, never the key)."""
    env = dict(os.environ) if env is None else env
    hits = [f"env:{name}" for name, value in env.items() if LIVE_KEY_RE.search(value or "")]
    for path in paths or []:
        if path.is_file():
            if LIVE_KEY_RE.search(path.read_text(encoding="utf-8", errors="ignore")):
                hits.append(f"file:{path}")
        elif path.is_dir():
            for f in path.rglob("*"):
                if f.is_file() and f.suffix in {".yaml", ".yml", ".env", ".json", ".toml", ".txt", ""}:
                    if LIVE_KEY_RE.search(f.read_text(encoding="utf-8", errors="ignore")):
                        hits.append(f"file:{f}")
    return hits


def require_test_key(name: str, value: str | None, prefixes: tuple[str, ...]) -> str:
    if not value:
        raise LiveKeyFound(f"{name} is not set")
    if not value.startswith(prefixes):
        raise LiveKeyFound(f"{name} must start with one of {prefixes}: refusing to run")
    return value


def preflight(config_dir: Path = Path("config"), extra_paths: list[Path] | None = None) -> None:
    hits = scan_for_live_keys([config_dir, Path(".env"), *(extra_paths or [])])
    if hits:
        raise LiveKeyFound("production keys found, refusing to start: " + ", ".join(hits))
