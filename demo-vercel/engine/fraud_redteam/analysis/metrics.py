"""Engine metrics: detection rate, false positives, precision, time-to-detect, simulated loss.

Only payment rows count (action_kind == "pay", not warm-up) and rows whose final status
is in EXCLUDED_FROM_METRICS (dry run, error, ...) are dropped from every numerator and
denominator. Only blocks by OUR engine (BLOCKED_BY_ENGINE) are detections or false
positives: issuer and rail declines are neither.
"""

from __future__ import annotations

from collections import defaultdict
from statistics import mean

from fraud_redteam.analysis.common import is_approved, is_blocked, metric_rows, ratio
from fraud_redteam.models import AgentInfo, FairnessGroup, MetricSet, TransactionRecord


def _time_to_detect(rows: list[TransactionRecord]) -> tuple[dict[str, tuple[int, float]], list[str]]:
    """Per fraud agent: (attempts up to and including the first engine block, simulated seconds).

    Returns the detected agents and, separately, the fraud agents never blocked.
    """
    by_agent: dict[str, list[TransactionRecord]] = defaultdict(list)
    for r in rows:
        # Row labels are the ground truth (they honour label_override), not AgentInfo.
        if r.is_fraud:
            by_agent[r.agent_id].append(r)
    detected: dict[str, tuple[int, float]] = {}
    never: list[str] = []
    for agent_id in sorted(by_agent):
        agent_rows = by_agent[agent_id]
        first_ts = agent_rows[0].sim_ts
        for i, r in enumerate(agent_rows):
            if is_blocked(r):
                detected[agent_id] = (i + 1, (r.sim_ts - first_ts).total_seconds())
                break
        else:
            never.append(agent_id)
    return detected, never


# Protection score weights (documented, deliberately simple):
#   score = 100 * (W_FRAUD * share of fraud euros stopped + W_SALES * share of honest euros kept)
# A 3DS challenge on an honest payment that still went through costs CHALLENGE_ABANDONMENT of its
# amount: an assumed share of customers who give up at the challenge. It is an assumption to tune
# per merchant, not a measured figure.
W_FRAUD = 0.5
W_SALES = 0.5
CHALLENGE_ABANDONMENT = 0.10


def protection_score(
    fraud_attempted_minor: int,
    fraud_loss_minor: int,
    legit_minor: int,
    legit_blocked_minor: int,
    legit_challenged_ok_minor: int,
) -> float | None:
    """0-100: 100 = every fraudulent euro stopped and every honest euro kept.

    legit_challenged_ok_minor: honest amounts challenged with 3DS but not blocked.
    Returns None when there is nothing to measure.
    """
    if fraud_attempted_minor <= 0 and legit_minor <= 0:
        return None
    fraud_part = 1.0 if fraud_attempted_minor <= 0 else 1.0 - fraud_loss_minor / fraud_attempted_minor
    if legit_minor <= 0:
        sales_part = 1.0
    else:
        lost = legit_blocked_minor + CHALLENGE_ABANDONMENT * legit_challenged_ok_minor
        sales_part = max(0.0, 1.0 - lost / legit_minor)
    return round(100.0 * (W_FRAUD * fraud_part + W_SALES * sales_part), 1)


def _metric_set(scope: str, rows: list[TransactionRecord]) -> MetricSet:
    fraud = [r for r in rows if r.is_fraud]
    legit = [r for r in rows if not r.is_fraud]
    fraud_blocked = sum(1 for r in fraud if is_blocked(r))
    legit_blocked = sum(1 for r in legit if is_blocked(r))
    fraud_approved = [r for r in fraud if is_approved(r)]
    detected, _ = _time_to_detect(rows)
    loss = sum(r.amount_minor or 0 for r in fraud_approved)
    fraud_attempted = sum(r.amount_minor or 0 for r in fraud)
    legit_total = sum(r.amount_minor or 0 for r in legit)
    legit_blocked_amt = sum(r.amount_minor or 0 for r in legit if is_blocked(r))
    legit_challenged_amt = sum(r.amount_minor or 0 for r in legit if r.three_ds_passed is not None)
    legit_challenged_ok = sum(r.amount_minor or 0 for r in legit if r.three_ds_passed is not None and not is_blocked(r))
    return MetricSet(
        fraud_attempted_amount_minor=fraud_attempted,
        legit_amount_minor=legit_total,
        legit_blocked_amount_minor=legit_blocked_amt,
        legit_challenged_amount_minor=legit_challenged_amt,
        protection_score=protection_score(fraud_attempted, loss, legit_total, legit_blocked_amt, legit_challenged_ok),
        scope=scope,
        n_payments=len(rows),
        n_fraud=len(fraud),
        n_legit=len(legit),
        detection_rate=ratio(fraud_blocked, len(fraud)),
        end_to_end_block_rate=ratio(len(fraud) - len(fraud_approved), len(fraud)),
        false_positive_rate=ratio(legit_blocked, len(legit)),
        legit_challenge_rate=ratio(sum(1 for r in legit if r.three_ds_passed is not None), len(legit)),
        precision=ratio(fraud_blocked, fraud_blocked + legit_blocked),
        fraud_approved_count=len(fraud_approved),
        simulated_loss_minor=loss,
        time_to_detect_attempts=mean(a for a, _ in detected.values()) if detected else None,
        time_to_detect_sim_seconds=mean(s for _, s in detected.values()) if detected else None,
        live_settlements=sum(1 for r in rows if r.settlement_live),
    )


def compute_metrics(
    records: list[TransactionRecord], agents: list[AgentInfo]
) -> tuple[MetricSet, list[MetricSet]]:
    """Overall metrics and one MetricSet per scenario_label (sorted by label)."""
    del agents  # labels come from the rows (ground truth with label_override)
    rows = metric_rows(records)
    overall = _metric_set("overall", rows)
    by_label: dict[str, list[TransactionRecord]] = defaultdict(list)
    for r in rows:
        by_label[r.scenario_label].append(r)
    per_scenario = [_metric_set(label, by_label[label]) for label in sorted(by_label)]
    return overall, per_scenario


FAIRNESS_REFERENCE = "benign_regular"  # regular human customers
FAIRNESS_RATIO_FLAG = 2.0  # flag a profile blocked at least this many times more than the reference
FAIRNESS_MIN_BLOCKED = 2  # ...and with at least this many blocked payments (avoid flagging noise)


def fairness_groups(records: list[TransactionRecord]) -> list[FairnessGroup]:
    """Block and challenge rates per legitimate (synthetic) customer profile, compared with regular
    customers. A profile is flagged when it is blocked FAIRNESS_RATIO_FLAG times more often (or at
    all, when regular customers are never blocked) with at least FAIRNESS_MIN_BLOCKED blocks."""
    rows = [r for r in metric_rows(records) if not r.is_fraud]
    by_profile: dict[str, list[TransactionRecord]] = defaultdict(list)
    for r in rows:
        by_profile[r.scenario_label].append(r)
    if not by_profile:
        return []
    ref_rows = by_profile.get(FAIRNESS_REFERENCE) or rows
    ref_rate = ratio(sum(1 for r in ref_rows if is_blocked(r)), len(ref_rows)) or 0.0
    ref_name = FAIRNESS_REFERENCE if FAIRNESS_REFERENCE in by_profile else "all legitimate customers"
    out: list[FairnessGroup] = []
    for profile in sorted(by_profile):
        prow = by_profile[profile]
        blocked = [r for r in prow if is_blocked(r)]
        rate = ratio(len(blocked), len(prow))
        if ref_rate > 0 and rate is not None:
            rel: float | None = rate / ref_rate
            flagged = rel >= FAIRNESS_RATIO_FLAG and len(blocked) >= FAIRNESS_MIN_BLOCKED and profile != FAIRNESS_REFERENCE
            note = f"blocked {rel:.1f}x more often than {ref_name}" if flagged else ""
        else:
            rel = None
            flagged = len(blocked) >= FAIRNESS_MIN_BLOCKED and profile != FAIRNESS_REFERENCE
            note = f"blocked {len(blocked)} times while {ref_name} are never blocked" if flagged else ""
        out.append(FairnessGroup(
            profile=profile,
            n_payments=len(prow),
            blocked=len(blocked),
            challenged=sum(1 for r in prow if r.three_ds_passed is not None),
            block_rate=rate,
            challenge_rate=ratio(sum(1 for r in prow if r.three_ds_passed is not None), len(prow)),
            blocked_amount_minor=sum(r.amount_minor or 0 for r in blocked),
            ratio_vs_reference=rel,
            flagged=flagged,
            note=note,
        ))
    return out


def undetected_fraud_agents(records: list[TransactionRecord], agents: list[AgentInfo]) -> list[str]:
    """Fraud agents with payment attempts that the engine never blocked (time-to-detect = infinity)."""
    del agents
    _, never = _time_to_detect(metric_rows(records))
    return never
