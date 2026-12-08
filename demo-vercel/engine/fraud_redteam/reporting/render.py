"""Write reports and comparisons to disk: JSON (model dump), Markdown and one self-contained HTML."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

from fraud_redteam.analysis.common import fmt_eur
from fraud_redteam.models import Comparison, Condition, InferredRule, Report
from fraud_redteam.reporting.builder import SEVERITY_IT
from fraud_redteam.reporting.compare import comparison_verdict

TEMPLATES_DIR = Path(__file__).parent / "templates"

DIMENSIONS_IT: dict[str, str] = {
    "amount_eur": "amount (EUR)",
    "attempts_per_card": "tries per card",
    "attempts_per_device": "payments per device",
    "attempts_per_ip": "payments per IP",
    "distinct_cards_per_device": "different cards per device",
    "card_country/ip_country/shipping_country": "card / IP / shipping countries",
    "method": "payment method",
    "three_ds_passed": "3DS passed",
    "detection_rate": "detection rate",
    "engine_decision": "engine decision",
    "final_status": "final outcome",
}
OPERATORS: dict[str, str] = {"<=": "≤", ">=": "≥", "!=": "≠", "==": "=", "in": "∈", "not in": "∉"}
ENTITIES_IT: dict[str, str] = {"card": "card", "bank_transfer": "bank transfer", "device": "device", "ip": "IP"}
DECISIONS_IT: dict[str, str] = {
    "approve": "approved",
    "challenge_3ds": "3DS check",
    "review": "manual review",
    "decline": "declined",
}
FINAL_IT: dict[str, str] = {
    "approved": "approved",
    "declined": "declined (engine)",
    "held_for_review": "held for review",
    "challenge_failed": "3DS failed",
    "issuer_declined": "declined (issuer)",
    "rail_declined": "declined (rail)",
    "dry_run": "dry run",
    "error": "error",
}
METRICS_IT: dict[str, str] = {
    "n_payments": "Payments",
    "n_fraud": "Frauds",
    "n_legit": "Legitimate",
    "detection_rate": "Detection rate",
    "end_to_end_block_rate": "End-to-end block",
    "false_positive_rate": "False positives",
    "legit_challenge_rate": "Legitimate sent to 3DS",
    "precision": "Precision",
    "fraud_approved_count": "Frauds approved",
    "simulated_loss_minor": "Simulated loss (EUR)",
    "time_to_detect_attempts": "Time-to-detect (tries)",
    "time_to_detect_sim_seconds": "Time-to-detect (simulated s)",
    "live_settlements": "Live settlements",
    "protection_score": "Protection score (0-100)",
    "legit_blocked_amount_minor": "Good customers turned away (EUR)",
    "legit_challenged_amount_minor": "Honest sales sent to 3DS (EUR)",
}
RATE_METRICS = {"detection_rate", "end_to_end_block_rate", "false_positive_rate", "legit_challenge_rate", "precision"}
EUR_METRICS = {"simulated_loss_minor", "legit_blocked_amount_minor", "legit_challenged_amount_minor"}
# Metrics where a higher value is better (for coloring deltas in compare).
HIGHER_IS_BETTER = {"detection_rate", "end_to_end_block_rate", "precision", "protection_score"}
LOWER_IS_BETTER = {
    "legit_blocked_amount_minor",
    "legit_challenged_amount_minor",
    "false_positive_rate",
    "legit_challenge_rate",
    "fraud_approved_count",
    "simulated_loss_minor",
    "time_to_detect_attempts",
    "time_to_detect_sim_seconds",
}


def _pct(value: float | None, digits: int = 1) -> str:
    if value is None:
        return "n/a"
    return f"{value * 100:.{digits}f}%"


def _num(value: Any, digits: int = 1) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, int) or (isinstance(value, float) and value.is_integer()):
        return f"{int(value):,}"
    return f"{value:,.{digits}f}"


def _value(value: Any) -> str:
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    if isinstance(value, (int, float, bool)):
        return _num(value, 2)
    return str(value)


def condition_text(c: Condition) -> str:
    dim = DIMENSIONS_IT.get(c.dimension, c.dimension)
    text = f"{dim} {OPERATORS.get(c.operator, c.operator)} {_value(c.value)}"
    if c.window:
        text += f" in {c.window}"
    if c.entity and c.dimension == "amount_eur":
        text += f" ({ENTITIES_IT.get(c.entity, c.entity)})"
    return text


def inferred_text(r: InferredRule) -> str:
    cond = " and ".join(condition_text(c) for c in r.conditions)
    return f"{cond} → {DECISIONS_IT.get(r.decision.value, r.decision.value)}"


def _delta(name: str, value: float | None) -> str:
    if value is None:
        return "n/a"
    if name in RATE_METRICS:
        return f"{value * 100:+.1f} pts"
    if name in EUR_METRICS:
        sign = "+" if value > 0 else "-" if value < 0 else "±"
        return f"{sign}{fmt_eur(abs(value))}"
    return f"{value:+.1f}" if not float(value).is_integer() else f"{int(value):+d}"


def _delta_class(name: str, value: float | None) -> str:
    if value is None or abs(value) < 1e-9:
        return "flat"
    if name in HIGHER_IS_BETTER:
        return "better" if value > 0 else "worse"
    if name in LOWER_IS_BETTER:
        return "better" if value < 0 else "worse"
    return "flat"


def _env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(enabled_extensions=("html", "html.j2"), default_for_string=False),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )
    env.filters.update(
        pct=_pct,
        num=_num,
        eur=fmt_eur,
        cond=condition_text,
        inferred=inferred_text,
        sev=lambda s: SEVERITY_IT.get(s, s),
        decision=lambda d: DECISIONS_IT.get(str(d), str(d)),
        final=lambda s: FINAL_IT.get(str(s), str(s)),
        metric=lambda m: METRICS_IT.get(m, m),
        delta=lambda v, name: _delta(name, v),
        delta_class=lambda v, name: _delta_class(name, v),
        value=_value,
    )
    return env


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def write_report(report: Report, out_dir: Path) -> dict[str, Path]:
    """Write report.json, report.md and report.html (self-contained) into out_dir."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    env = _env()
    severity_counts = {s: sum(1 for f in report.findings if f.severity == s) for s in SEVERITY_IT}
    ctx = {"r": report, "m": report.metrics_overall, "severity_counts": severity_counts}
    return {
        "json": _write(out_dir / "report.json", report.model_dump_json(indent=2)),
        "md": _write(out_dir / "report.md", env.get_template("report.md.j2").render(**ctx)),
        "html": _write(out_dir / "report.html", env.get_template("report.html.j2").render(**ctx)),
    }


def write_comparison(cmp: Comparison, a: Report, b: Report, out_dir: Path) -> dict[str, Path]:
    """Write compare.md and compare.html into out_dir."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    env = _env()
    ok, headline = comparison_verdict(cmp)
    counts = {s: sum(1 for i in cmp.findings if i.state == s) for s in ("closed", "new", "persistent")}
    ctx = {
        "cmp": cmp,
        "a": a,
        "b": b,
        "ok": ok,
        "headline": headline,
        "counts": counts,
        "metric_names": list(METRICS_IT),
        "rate_metrics": RATE_METRICS,
    }
    return {
        "md": _write(out_dir / "compare.md", env.get_template("compare.md.j2").render(**ctx)),
        "html": _write(out_dir / "compare.html", env.get_template("compare.html.j2").render(**ctx)),
    }


def load_report(path: Path | str) -> Report:
    """Read a report.json written by write_report (or the run directory containing it)."""
    target = Path(path)
    if target.is_dir():
        target = target / "report.json"
    return Report.model_validate_json(target.read_text(encoding="utf-8"))
