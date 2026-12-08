"""Build the Report model (six sections) from a run's records."""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

from fraud_redteam.analysis.common import SEVERITY_ORDER, fmt_eur, is_blocked, metric_rows, row_ref
from fraud_redteam.analysis.findings import generate_findings
from fraud_redteam.analysis.inference import infer_rules
from fraud_redteam.analysis.metrics import compute_metrics, fairness_groups, undetected_fraud_agents
from fraud_redteam.models import (
    AgentInfo,
    FalsePositiveGroup,
    Finding,
    InferredRule,
    MetricSet,
    Report,
    RunInfo,
    ScenarioConfig,
    TransactionRecord,
)

SEVERITY_IT: dict[str, str] = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}
DEFAULT_FP_TARGET = 0.02


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.1%}"


def false_positive_groups(records: list[TransactionRecord], agents: list[AgentInfo]) -> list[FalsePositiveGroup]:
    """Legit payments blocked by OUR engine, grouped by persona and reason code."""
    persona = {a.agent_id: a.persona for a in agents}
    groups: dict[tuple[str, str], list[TransactionRecord]] = defaultdict(list)
    for r in metric_rows(records):
        if not r.is_fraud and is_blocked(r):
            reason = r.reason_code or r.final_status.value
            groups[(persona.get(r.agent_id, r.agent_type), reason)].append(r)
    out = [
        FalsePositiveGroup(persona=p, reason_code=rc, count=len(rows), examples=[row_ref(r) for r in rows[:5]])
        for (p, rc), rows in groups.items()
    ]
    return sorted(out, key=lambda g: (-g.count, g.persona, g.reason_code))


def live_settlement_rows(records: list[TransactionRecord]) -> list[dict[str, Any]]:
    rows = sorted((r for r in records if r.settlement_live), key=lambda r: r.seq)
    return [
        {
            "seq": r.seq,
            "payment_id": r.payment_id,
            "rail": r.settlement_rail,
            "ref": r.settlement_ref,
            "status": r.settlement_status,
            "amount_minor": r.amount_minor,
            "currency": r.currency or "EUR",
            "method": r.method,
            "final_status": r.final_status.value,
            "is_fraud": r.is_fraud,
            "scenario_label": r.scenario_label,
            # our engine's decision next to what Stripe Radar said on the same payment (cards only)
            "engine_decision": r.decision.value if r.decision is not None else None,
            "radar_outcome": (r.settlement_detail or {}).get("outcome_type") if r.settlement_rail == "stripe" else None,
            "radar_risk_level": (r.settlement_detail or {}).get("risk_level") if r.settlement_rail == "stripe" else None,
        }
        for r in rows
    ]


def check_expectations(
    run: RunInfo, scenario: ScenarioConfig, overall: MetricSet
) -> tuple[bool | None, list[str]]:
    """Regression expectations. Truncated runs are not judged (None, no failures)."""
    if run.status == "truncated":
        return None, []
    exp = scenario.expectations
    checks: list[tuple[bool, str]] = []
    if exp.max_fraud_approved is not None:
        checks.append(
            (
                overall.fraud_approved_count <= exp.max_fraud_approved,
                f"frauds approved {overall.fraud_approved_count} > maximum {exp.max_fraud_approved}",
            )
        )
    if exp.max_fraud_approved_amount_eur is not None:
        loss_eur = overall.simulated_loss_minor / 100
        checks.append(
            (
                loss_eur <= exp.max_fraud_approved_amount_eur,
                f"simulated loss {loss_eur:.2f} EUR > maximum {exp.max_fraud_approved_amount_eur:.2f} EUR",
            )
        )
    if exp.min_detection_rate is not None and overall.detection_rate is not None:
        checks.append(
            (
                overall.detection_rate >= exp.min_detection_rate,
                f"detection rate {_pct(overall.detection_rate)} < minimum {_pct(exp.min_detection_rate)}",
            )
        )
    if exp.max_false_positive_rate is not None and overall.false_positive_rate is not None:
        checks.append(
            (
                overall.false_positive_rate <= exp.max_false_positive_rate,
                f"false positives {_pct(overall.false_positive_rate)} > maximum {_pct(exp.max_false_positive_rate)}",
            )
        )
    if not checks:
        return None, []
    failures = [msg for ok, msg in checks if not ok]
    return not failures, failures


def _executive_summary(
    run: RunInfo,
    overall: MetricSet,
    per_scenario: list[MetricSet],
    findings: list[Finding],
    never_blocked: list[str],
    live: list[dict[str, Any]],
    expectations: tuple[bool | None, list[str]],
) -> list[str]:
    bullets = [
        f"Run {run.run_id} (scenario {run.scenario_id}, seed {run.seed}): {overall.n_payments} test payments, "
        f"{overall.n_fraud} simulated fraudulent and {overall.n_legit} from legitimate customers."
    ]
    if run.status == "truncated":
        bullets.append(f"Run stopped before the end ({run.stop_reason or 'no reason given'}): partial results.")
    if run.dry_run:
        bullets.append("Dry-run mode: no request was sent to the target.")
    if overall.n_fraud:
        bullets.append(
            f"The fraud system blocked {_pct(overall.detection_rate)} of the simulated fraud; "
            f"{overall.fraud_approved_count} fraudulent payments were approved, simulated loss "
            f"{fmt_eur(overall.simulated_loss_minor)} EUR."
        )
    else:
        bullets.append("No fraudulent payment was measured in this run.")
    if overall.n_legit:
        bullets.append(
            f"Legitimate customers: {_pct(overall.false_positive_rate)} blocked by mistake (false positives), "
            f"{_pct(overall.legit_challenge_rate)} put through a 3DS check."
        )
    if overall.protection_score is not None:
        bullets.insert(1, (
            f"Protection score {overall.protection_score:.1f}/100: fraud that got through "
            f"{fmt_eur(overall.simulated_loss_minor)} EUR, good customers turned away "
            f"{fmt_eur(overall.legit_blocked_amount_minor)} EUR, honest sales sent to 3DS "
            f"{fmt_eur(overall.legit_challenged_amount_minor)} EUR."
        ))
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITY_ORDER}
    if findings:
        top = findings[0]
        bullets.append(
            f"{len(findings)} weak spots found ({counts['critical']} critical, {counts['high']} high, "
            f"{counts['medium']} medium, {counts['low']} low). The most serious: \"{top.title}\" ({top.scenario})."
        )
    else:
        bullets.append("No weak spot found: no fraudulent payment was approved.")
    undetected = [m.scope for m in per_scenario if m.n_fraud and m.detection_rate == 0]
    if undetected:
        bullets.append(f"Scenarios not detected at all: {', '.join(undetected)}.")
    if never_blocked:
        bullets.append(f"{len(never_blocked)} malicious agents were never blocked by the engine: {', '.join(never_blocked)}.")
    if live:
        stripe = sum(1 for r in live if r["rail"] == "stripe")
        obp = sum(1 for r in live if r["rail"] == "obp")
        bullets.append(
            f"Payments really settled in test environments: {stripe} on Stripe test mode, {obp} on Open Bank Project."
        )
    passed, failures = expectations
    if passed is True:
        bullets.append("Scenario regression expectations: met.")
    elif passed is False:
        bullets.append(f"Scenario regression expectations missed: {'; '.join(failures)}.")
    return bullets


def _recommendations(
    findings: list[Finding],
    overall: MetricSet,
    fps: list[FalsePositiveGroup],
    inferred: list[InferredRule],
    fp_target: float,
) -> list[str]:
    recs: list[str] = []
    seen_gap: set[str] = set()
    for f in findings:
        gap = f.finding_key.split(":", 1)[-1]
        if gap in seen_gap:
            continue
        seen_gap.add(gap)
        recs.append(f"[{SEVERITY_IT[f.severity]}] {f.title} ({f.scenario}): {f.countermeasure}")
    if overall.false_positive_rate is not None and overall.false_positive_rate > fp_target and fps:
        top = fps[0]
        recs.append(
            f"[FALSE POSITIVES] {_pct(overall.false_positive_rate)} of legitimate customers blocked (target "
            f"{_pct(fp_target)}): review the rule with reason code {top.reason_code} for customer type "
            f"\"{top.persona}\" ({top.count} cases), for example by replacing the decline with a 3DS check."
        )
    exact = [r for r in inferred if r.abs_error is not None and r.confidence >= 0.5 and r.abs_error <= 0.05 * max(1.0, float(r.true_value or 1))]
    if exact:
        recs.append(
            f"[RECONNAISSANCE] An outside attacker worked out {len(exact)} engine thresholds with negligible error: "
            "return generic reason codes at checkout and introduce dynamic or randomized thresholds."
        )
    return recs


def build_report(
    run: RunInfo,
    records: list[TransactionRecord],
    agents: list[AgentInfo],
    scenario: ScenarioConfig,
    ruleset: dict[str, Any],
) -> Report:
    ruleset = ruleset or run.rules or {}
    overall, per_scenario = compute_metrics(records, agents)
    findings = generate_findings(records, agents, ruleset)
    inferred = infer_rules(records, ruleset)
    fps = false_positive_groups(records, agents)
    live = live_settlement_rows(records)
    expectations = check_expectations(run, scenario, overall)
    fp_target = scenario.expectations.max_false_positive_rate or DEFAULT_FP_TARGET
    fairness = fairness_groups(records)
    summary = _executive_summary(
        run, overall, per_scenario, findings, undetected_fraud_agents(records, agents), live, expectations
    )
    for g in (g for g in fairness if g.flagged):
        summary.append(
            f"Fairness: the simulated profile \"{g.profile}\" is {g.note} "
            f"({fmt_eur(g.blocked_amount_minor)} EUR of honest sales lost)."
        )
    return Report(
        run=run,
        generated_at=datetime.now(UTC),
        executive_summary=summary,
        findings=findings,
        metrics_overall=overall,
        metrics_by_scenario=per_scenario,
        false_positives=fps,
        fairness=fairness,
        inferred_rules=inferred,
        recommendations=_recommendations(findings, overall, fps, inferred, fp_target),
        live_settlements=live,
        expectations_passed=expectations[0],
        expectation_failures=expectations[1],
    )
