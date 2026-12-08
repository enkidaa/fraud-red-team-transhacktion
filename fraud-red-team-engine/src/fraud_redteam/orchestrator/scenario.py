"""Scenario loading, snapshotting and agent registry discovery."""

from __future__ import annotations

import hashlib
import importlib
import json
import logging
import pkgutil
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from fraud_redteam.models import ScenarioConfig

log = logging.getLogger(__name__)


def load_scenario(path: Path) -> ScenarioConfig:
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"scenario {path} is not a YAML mapping")
    scenario = ScenarioConfig.model_validate(data)
    start = scenario.simulated_start
    if start.tzinfo is None:
        scenario = scenario.model_copy(update={"simulated_start": start.replace(tzinfo=UTC)})
    return scenario


def _jsonable(value: Any) -> Any:
    if isinstance(value, timedelta):
        seconds = value.total_seconds()
        return f"{int(seconds)}s" if seconds.is_integer() else f"{seconds}s"
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {k: _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    return value


def scenario_snapshot(scenario: ScenarioConfig) -> dict[str, Any]:
    """JSON-safe dump that ScenarioConfig.model_validate can read back (durations as '123s')."""
    return _jsonable(scenario.model_dump(mode="python"))


def resolve_rules_path(rules: str, scenario_path: Path) -> Path:
    candidate = Path(rules)
    if candidate.is_absolute() or candidate.exists():
        return candidate
    for base in (scenario_path.parent, *scenario_path.parent.parents):
        if (base / rules).exists():
            return base / rules
    return candidate


def fallback_ruleset_hash(ruleset: dict[str, Any]) -> str:
    canonical = json.dumps(ruleset, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_rules(path: Path) -> tuple[dict[str, Any], str]:
    """Ruleset and its hash, using the fraud engine's own loader when it is available."""
    try:
        from fraud_redteam.mock_checkout.fraud_engine.rules import load_ruleset, ruleset_hash
    except ImportError:
        log.warning("fraud engine rules module not importable; loading %s as plain YAML", path)
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        return data, fallback_ruleset_hash(data)
    ruleset = load_ruleset(path)
    return ruleset, ruleset_hash(ruleset)


def load_agent_registry() -> tuple[dict[str, type], list[str]]:
    """Import every agent module, tolerating broken ones. Returns (registry, warnings)."""
    from fraud_redteam.agents import base

    warnings: list[str] = []
    for sub in ("scripted", "benign", "adaptive"):
        try:
            pkg = importlib.import_module(f"fraud_redteam.agents.{sub}")
        except Exception as exc:  # noqa: BLE001 - a broken package must not hide the others
            warnings.append(f"agent package {sub}: {type(exc).__name__}: {exc}")
            continue
        for mod in pkgutil.iter_modules(pkg.__path__):
            name = f"fraud_redteam.agents.{sub}.{mod.name}"
            try:
                importlib.import_module(name)
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"agent module {name}: {type(exc).__name__}: {exc}")
    for w in warnings:
        log.warning(w)
    return dict(base._REGISTRY), warnings
