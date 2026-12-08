"""Run comparison (regression test of the rules): findings closed / new / persistent, metric deltas."""

from __future__ import annotations

from fraud_redteam.models import Comparison, ComparisonItem, MetricSet, Report

COMPARED_METRICS: tuple[str, ...] = (
    "protection_score",
    "legit_blocked_amount_minor",
    "legit_challenged_amount_minor",
    "n_payments",
    "n_fraud",
    "n_legit",
    "detection_rate",
    "end_to_end_block_rate",
    "false_positive_rate",
    "legit_challenge_rate",
    "precision",
    "fraud_approved_count",
    "simulated_loss_minor",
    "time_to_detect_attempts",
    "time_to_detect_sim_seconds",
    "live_settlements",
)
# Below this absolute change a rate is considered unchanged.
EPSILON = 1e-9


def _scopes(report: Report) -> dict[str, MetricSet]:
    out = {"overall": report.metrics_overall}
    out.update({m.scope: m for m in report.metrics_by_scenario})
    return out


def compare_reports(a: Report, b: Report) -> Comparison:
    """Findings matched by finding_key; metric deltas are b - a for every scope in either run."""
    fa = {f.finding_key: f for f in a.findings}
    fb = {f.finding_key: f for f in b.findings}
    items: list[ComparisonItem] = []
    for key in sorted(fa.keys() | fb.keys()):
        if key in fa and key in fb:
            state = "persistent"
        elif key in fa:
            state = "closed"
        else:
            state = "new"
        title = (fb.get(key) or fa[key]).title
        items.append(ComparisonItem(finding_key=key, title=title, state=state))
    order = {"closed": 0, "new": 1, "persistent": 2}
    items.sort(key=lambda i: (order[i.state], i.finding_key))

    sa, sb = _scopes(a), _scopes(b)
    deltas: dict[str, dict[str, float | None]] = {}
    for scope in ["overall"] + sorted((sa.keys() | sb.keys()) - {"overall"}):
        ma, mb = sa.get(scope), sb.get(scope)
        row: dict[str, float | None] = {}
        for name in COMPARED_METRICS:
            va = getattr(ma, name) if ma else None
            vb = getattr(mb, name) if mb else None
            row[name] = None if va is None or vb is None else float(vb) - float(va)
        deltas[scope] = row
    return Comparison(run_a=a.run.run_id, run_b=b.run.run_id, findings=items, metric_deltas=deltas)


def comparison_verdict(cmp: Comparison) -> tuple[bool, str]:
    """Headline: did the change close findings without raising false positives?"""
    closed = sum(1 for i in cmp.findings if i.state == "closed")
    new = sum(1 for i in cmp.findings if i.state == "new")
    fp_delta = cmp.metric_deltas.get("overall", {}).get("false_positive_rate")
    fp_up = fp_delta is not None and fp_delta > EPSILON
    fp_text = "n/a" if fp_delta is None else f"{fp_delta * 100:+.1f} pts"
    if closed and not fp_up and not new:
        return True, f"Yes: the change closed {closed} weak spots without raising false positives (false positive change {fp_text})."
    if closed and not fp_up:
        return False, f"Partly: {closed} weak spots closed without raising false positives, but {new} new weak spots appeared (false positive change {fp_text})."
    if closed and fp_up:
        return False, f"No: {closed} weak spots closed, but false positives went up (false positive change {fp_text})."
    if new:
        return False, f"No: no weak spot closed and {new} new ones appeared (false positive change {fp_text})."
    return False, f"No change in weak spots (false positive change {fp_text})."
