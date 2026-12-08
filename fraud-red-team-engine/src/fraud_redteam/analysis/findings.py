"""Findings: the envelope of the fraudulent payments that got through, with countermeasures.

For each fraud scenario we look only at what was APPROVED and describe its envelope
(max amount, max attempts per entity and window, country combinations, payment method).
Each gap type becomes one Finding with a stable finding_key "<scenario>:<gap_type>" and a
countermeasure (plus Stripe Radar rule and OBP control) from config/countermeasures.yaml.
"""

from __future__ import annotations

import math
from collections import defaultdict
from datetime import timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from fraud_redteam.analysis.common import (
    SEVERITY_ORDER,
    WindowIndex,
    fmt_eur,
    is_approved,
    is_blocked,
    metric_rows,
    row_ref,
)
from fraud_redteam.analysis.metrics import compute_metrics
from fraud_redteam.models import (
    AgentInfo,
    Condition,
    Decision,
    FinalStatus,
    Finding,
    Severity,
    TransactionRecord,
)

DEFAULT_CATALOG_PATH = Path(__file__).resolve().parents[3] / "config" / "countermeasures.yaml"

H1 = timedelta(hours=1)
D1 = timedelta(days=1)
MAX_EVIDENCE = 10
# Minimum value of a measured maximum before it is reported as a gap of its own.
CARD_VELOCITY_MIN = {"1h": 2, "24h": 4}
ENTITY_VELOCITY_MIN = {"1h": 3, "24h": 6}
CARDS_PER_DEVICE_MIN = 3

_FALLBACK_ENTRY: dict[str, str] = {
    "title": "Weak spot in scenario {scenario}",
    "description": "Fraudulent payments approved in scenario {scenario}.",
    "countermeasure": "Add a rule that covers the listed conditions, then re-run the scenario.",
}


class _SafeDict(dict[str, Any]):
    def __missing__(self, key: str) -> str:
        return "{" + key + "}"


@lru_cache(maxsize=4)
def _load_catalog_cached(path: str) -> dict[str, dict[str, str]]:
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    return {k: {kk: str(vv) for kk, vv in v.items()} for k, v in (data.get("gaps") or {}).items()}


def load_countermeasures(path: Path | str | None = None) -> dict[str, dict[str, str]]:
    """Countermeasure catalog keyed by gap type (title, description, countermeasure, radar_rule, obp_control)."""
    target = Path(path) if path else DEFAULT_CATALOG_PATH
    if not target.exists():
        return {}
    return _load_catalog_cached(str(target))


def _num(value: float) -> str:
    """Number for templates: dot decimal so the same text works inside Radar rules."""
    return str(int(value)) if float(value).is_integer() else f"{value:.2f}"


def severity_for(impact_minor: int, detection_rate: float | None) -> Severity:
    """Severity from impact (approved fraudulent amount) and the scenario detection rate."""
    impact_level = 3 if impact_minor >= 100_000 else 2 if impact_minor >= 25_000 else 1 if impact_minor >= 5_000 else 0
    if detection_rate is None or detection_rate == 0:
        detection_level = 3
    elif detection_rate < 0.5:
        detection_level = 2
    elif detection_rate < 0.8:
        detection_level = 1
    else:
        detection_level = 0
    score = impact_level + detection_level
    if score >= 5:
        return "critical"
    if score >= 3:
        return "high"
    if score >= 2:
        return "medium"
    return "low"


def _cap(severity: Severity, cap: Severity) -> Severity:
    return severity if SEVERITY_ORDER[severity] >= SEVERITY_ORDER[cap] else cap


class _Builder:
    def __init__(self, records: list[TransactionRecord], catalog: dict[str, dict[str, str]]) -> None:
        self.records = records
        self.catalog = catalog
        self.index = WindowIndex(records)

    def make(
        self,
        *,
        scenario: str,
        gap_type: str,
        rows: list[TransactionRecord],
        conditions: list[Condition],
        detection_rate: float | None,
        values: dict[str, Any],
        evidence_rows: list[TransactionRecord] | None = None,
        severity_cap: Severity | None = None,
        impact_minor: int | None = None,
    ) -> Finding:
        impact = sum(r.amount_minor or 0 for r in rows) if impact_minor is None else impact_minor
        amounts = [r.amount_eur for r in rows if r.amount_minor]
        max_amount = max(amounts) if amounts else 0.0
        suggested_amount = max(1, math.floor(max_amount * 0.8)) if max_amount else 50
        max_count = int(values.get("max_count", 1))
        suggested_count = max(1, max_count - 1)
        fill = _SafeDict(
            scenario=scenario,
            max_amount_eur=_num(max_amount),
            suggested_amount_eur=_num(suggested_amount),
            monthly_amount_eur=_num(suggested_amount * 3),
            max_count=max_count,
            suggested_count=suggested_count,
            suggested_monthly_count=max(1, suggested_count * 5),
            window="1h",
            combos="",
            n_rows=len(rows),
            impact_eur=fmt_eur(impact),
            detection_pct="n/d" if detection_rate is None else f"{detection_rate:.0%}",
        )
        fill.update(values)
        entry = self.catalog.get(gap_type) or self.catalog.get("default") or _FALLBACK_ENTRY
        countermeasure = entry.get("countermeasure", "").format_map(fill).strip()
        if not countermeasure:
            countermeasure = _FALLBACK_ENTRY["countermeasure"]
        severity = severity_for(impact, detection_rate)
        if severity_cap:
            severity = _cap(severity, severity_cap)
        ev_rows = evidence_rows if evidence_rows is not None else rows
        evidence = [row_ref(r) for r in sorted(ev_rows, key=lambda r: (-(r.amount_minor or 0), r.seq))]
        return Finding(
            finding_key=f"{scenario}:{gap_type}",
            title=entry.get("title", _FALLBACK_ENTRY["title"]).format_map(fill).strip(),
            severity=severity,
            scenario=scenario,
            description=entry.get("description", "").format_map(fill).strip(),
            conditions=conditions,
            evidence=evidence[:MAX_EVIDENCE],
            impact_minor=impact,
            countermeasure=countermeasure,
            radar_rule=entry["radar_rule"].format_map(fill).strip() if entry.get("radar_rule") else None,
            obp_control=entry["obp_control"].format_map(fill).strip() if entry.get("obp_control") else None,
        )

    # --- measurements on approved rows -------------------------------------------------

    def max_count(self, entity: str, rows: list[TransactionRecord], window: timedelta) -> int:
        return max((self.index.count(entity, r, window) for r in rows), default=0)

    def repeats(self, entity: str, rows: list[TransactionRecord], window: timedelta) -> list[TransactionRecord]:
        return [r for r in rows if self.index.count(entity, r, window) >= 2]

    def max_cards_per_device(self, rows: list[TransactionRecord]) -> int:
        return max((self.index.distinct_cards_on_device(r, D1) for r in rows), default=0)


def _geo_combo(r: TransactionRecord) -> str | None:
    countries = {c for c in (r.card_country, r.ip_country, r.shipping_country) if c}
    if len(countries) < 2:
        return None
    return f"carta {r.card_country or '?'} / IP {r.ip_country or '?'} / spedizione {r.shipping_country or '?'}"


# Scenario label of an agentic attacker -> agent-specific gap type in config/countermeasures.yaml.
AGENTIC_GAPS: dict[str, str] = {
    "agent_prompt_injection": "agent_unapproved_seller",
    "agent_mandate_drift": "agent_mandate_drift",
    "rogue_ai_agent": "agent_over_mandate",
    "checkout_bot": "undeclared_automation",
}


def _scenario_findings(
    b: _Builder, scenario: str, fraud_rows: list[TransactionRecord], detection_rate: float | None
) -> list[Finding]:
    findings: list[Finding] = []
    approved = [r for r in fraud_rows if is_approved(r)]
    card_rows = [r for r in approved if r.method != "bank_transfer"]

    if fraud_rows and not any(is_blocked(r) for r in fraud_rows):
        findings.append(
            b.make(
                scenario=scenario,
                gap_type="not_detected",
                rows=approved,
                conditions=[Condition(dimension="detection_rate", operator="==", value=0.0)],
                detection_rate=detection_rate,
                values={},
                evidence_rows=approved or fraud_rows,
                severity_cap=None,
            ).model_copy(update={"severity": "critical" if approved else "high"})
        )

    if approved:
        conditions: list[Condition] = []
        by_method: dict[str, list[TransactionRecord]] = defaultdict(list)
        for r in approved:
            by_method[r.method or "card"].append(r)
        for method, rows in sorted(by_method.items()):
            conditions.append(
                Condition(dimension="amount_eur", operator="<=", value=max(r.amount_eur for r in rows), entity=method)
            )
        for entity in ("card", "device", "ip"):
            source = card_rows if entity == "card" else approved
            hourly = b.max_count(entity, source, H1)
            daily = b.max_count(entity, source, D1)
            for label, value in (("1h", hourly), ("24h", daily)):
                # The daily maximum adds information only when it differs from the hourly one.
                if value and not (label == "24h" and value == hourly):
                    conditions.append(
                        Condition(
                            dimension=f"attempts_per_{entity}", operator="<=", value=value, entity=entity, window=label
                        )
                    )
        cards_on_device = b.max_cards_per_device(card_rows)
        if cards_on_device >= 2:
            conditions.append(
                Condition(
                    dimension="distinct_cards_per_device", operator="<=", value=cards_on_device, entity="device", window="24h"
                )
            )
        combos = sorted({c for r in approved if (c := _geo_combo(r))})
        if combos:
            conditions.append(Condition(dimension="card_country/ip_country/shipping_country", operator="in", value=combos))
        conditions.append(Condition(dimension="method", operator="in", value=sorted(by_method)))
        # The 3DS threshold suggestion applies to cards: base it on card amounts when there are any.
        envelope_values: dict[str, Any] = {}
        if card_rows:
            card_max = max(r.amount_eur for r in card_rows)
            envelope_values["suggested_amount_eur"] = _num(max(1, math.floor(card_max * 0.8)))
        findings.append(
            b.make(
                scenario=scenario,
                gap_type="amount_envelope",
                rows=approved,
                conditions=conditions,
                detection_rate=detection_rate,
                values=envelope_values,
            )
        )

        # Velocity per entity: report the 1h window if it is notable, else the 24h one.
        for entity, gap_type, minimum in (
            ("card", "card_velocity", CARD_VELOCITY_MIN),
            ("device", "device_velocity", ENTITY_VELOCITY_MIN),
            ("ip", "ip_velocity", ENTITY_VELOCITY_MIN),
        ):
            source = card_rows if entity == "card" else approved
            for label, window in (("1h", H1), ("24h", D1)):
                value = b.max_count(entity, source, window)
                if value >= minimum[label]:
                    rows = b.repeats(entity, source, window)
                    findings.append(
                        b.make(
                            scenario=scenario,
                            gap_type=gap_type,
                            rows=rows,
                            conditions=[
                                Condition(
                                    dimension=f"attempts_per_{entity}",
                                    operator="<=",
                                    value=value,
                                    entity=entity,
                                    window=label,
                                )
                            ],
                            detection_rate=detection_rate,
                            values={"max_count": value, "window": label},
                        )
                    )
                    break

        if cards_on_device >= CARDS_PER_DEVICE_MIN:
            rows = [r for r in card_rows if b.index.distinct_cards_on_device(r, D1) >= 2]
            findings.append(
                b.make(
                    scenario=scenario,
                    gap_type="cards_per_device",
                    rows=rows,
                    conditions=[
                        Condition(
                            dimension="distinct_cards_per_device",
                            operator="<=",
                            value=cards_on_device,
                            entity="device",
                            window="24h",
                        )
                    ],
                    detection_rate=detection_rate,
                    values={"max_count": cards_on_device, "window": "24h"},
                )
            )

        geo_rows = [r for r in approved if _geo_combo(r)]
        if geo_rows:
            findings.append(
                b.make(
                    scenario=scenario,
                    gap_type="geo_mismatch",
                    rows=geo_rows,
                    conditions=[
                        Condition(dimension="card_country/ip_country/shipping_country", operator="in", value=combos)
                    ],
                    detection_rate=detection_rate,
                    values={"combos": "; ".join(combos)},
                )
            )

        bank_rows = by_method.get("bank_transfer", [])
        if bank_rows:
            findings.append(
                b.make(
                    scenario=scenario,
                    gap_type="bank_transfer",
                    rows=bank_rows,
                    conditions=[
                        Condition(dimension="method", operator="==", value="bank_transfer"),
                        Condition(
                            dimension="amount_eur",
                            operator="<=",
                            value=max(r.amount_eur for r in bank_rows),
                            entity="bank_transfer",
                        ),
                    ],
                    detection_rate=detection_rate,
                    values={},
                )
            )

        passed_3ds = [r for r in approved if r.three_ds_passed is True]
        if passed_3ds:
            findings.append(
                b.make(
                    scenario=scenario,
                    gap_type="challenge_passed",
                    rows=passed_3ds,
                    conditions=[
                        Condition(dimension="three_ds_passed", operator="==", value=True),
                        Condition(dimension="amount_eur", operator="<=", value=max(r.amount_eur for r in passed_3ds)),
                    ],
                    detection_rate=detection_rate,
                    values={},
                )
            )

    # AI agents acting outside what their user authorised: one agent-specific gap per scenario.
    agent_gap = AGENTIC_GAPS.get(scenario)
    if agent_gap and approved:
        findings.append(
            b.make(
                scenario=scenario,
                gap_type=agent_gap,
                rows=approved,
                conditions=[
                    Condition(dimension="actor", operator="==", value="ai_agent"),
                    Condition(dimension="mandate_signature", operator="==", value="valid" if agent_gap != "agent_forged_mandate" else "invalid"),
                    Condition(dimension="amount_eur", operator="<=", value=max(r.amount_eur for r in approved)),
                ],
                detection_rate=detection_rate,
                values={},
            )
        )

    # Approved by our engine, stopped only downstream (issuer or rail): luck, not detection.
    downstream = [
        r
        for r in fraud_rows
        if r.final_status in (FinalStatus.ISSUER_DECLINED, FinalStatus.RAIL_DECLINED)
        and r.decision in (None, Decision.APPROVE, Decision.CHALLENGE_3DS)
    ]
    if downstream:
        findings.append(
            b.make(
                scenario=scenario,
                gap_type="issuer_reliance",
                rows=downstream,
                conditions=[
                    Condition(dimension="engine_decision", operator="==", value="approve"),
                    Condition(dimension="final_status", operator="in", value=sorted({r.final_status.value for r in downstream})),
                ],
                detection_rate=detection_rate,
                values={"max_count": max(2, len(downstream))},
                severity_cap="medium",
            )
        )
    return findings


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], -f.impact_minor, f.finding_key))


def generate_findings(
    records: list[TransactionRecord],
    agents: list[AgentInfo],
    ruleset: dict[str, Any],
    catalog: dict[str, dict[str, str]] | None = None,
) -> list[Finding]:
    """Findings for every fraud scenario, sorted by severity then impact."""
    del ruleset  # findings describe observed behaviour; the ruleset is used by infer_rules
    rows = metric_rows(records)
    _, per_scenario = compute_metrics(records, agents)
    detection = {m.scope: m.detection_rate for m in per_scenario}
    builder = _Builder(records, catalog if catalog is not None else load_countermeasures())
    by_scenario: dict[str, list[TransactionRecord]] = defaultdict(list)
    for r in rows:
        if r.is_fraud:
            by_scenario[r.scenario_label].append(r)
    findings: list[Finding] = []
    for scenario in sorted(by_scenario):
        findings.extend(_scenario_findings(builder, scenario, by_scenario[scenario], detection.get(scenario)))
    return sort_findings(findings)
