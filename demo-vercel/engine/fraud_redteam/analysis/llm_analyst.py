"""Claude as the defensive analyst of a finished run (`fraud-redteam analyze <run_id>`).

The attack side stays with the scripted and bandit agents. After a run, Claude reads the report
(findings, metrics, legitimate-customer profiles, current ruleset) and returns, through structured
outputs:
- a plain-language summary and, for each finding, why the fraud got through and how to fix it;
- new rules for OUR engine, in a flat schema that is converted to the engine's rule types and
  validated with the engine's own pydantic models (invalid proposals are reported and dropped);
- the residual risks that these rule types cannot close.

Verification closes the loop: the accepted rules are appended to the run's ruleset, the same
scenario is re-run offline with the new ruleset, and the two runs are compared (findings closed /
new / persistent, detection rate, false positives, simulated loss). Nothing is applied to the
config files: the proposed ruleset is written next to the run for a human to review.

The HTTP client is built by safety.build_client("llm"), so the allowlist applies here too.
"""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import anthropic
import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from fraud_redteam.agents.adaptive.llm_http import bridged_client
from fraud_redteam.mock_checkout.fraud_engine.rules import Ruleset
from fraud_redteam.safety.allowlist import build_client, load_safety_config

DEFAULT_MODEL = "claude-haiku-5-5"

RuleType = Literal["velocity", "amount_threshold", "geo_mismatch", "distinct_count", "decline_rate", "sequential_cards"]
EntityName = Literal["card", "device", "ip", "account", "email", "bank_account"]
GeoPair = Literal["card-ip", "card-shipping", "ip-shipping", "card-billing", "ip-billing", "shipping-billing"]
Method = Literal["card", "bank_transfer"]

RULE_TYPES_HELP = """\
Rule types of our engine (score = sum of the fired rules' scores, capped at 100; the thresholds below map
the score to approve / challenge_3ds / review / decline). Windows are durations such as "30m", "1h", "24h", "7d".
- velocity: fires when the number of attempts of `entity` in the window (current one included) exceeds max_count.
- amount_threshold: fires when the amount in EUR is greater than max_amount_eur.
- geo_mismatch: adds score for each pair of countries in `pairs` that are both known and differ
  ("card" = country of the card BIN or of the bank account).
- distinct_count: fires when the number of distinct `distinct` values seen with `entity` in the window exceeds max_distinct.
- decline_rate: over the previous attempts of `entity` in the window, fires when there are at least min_attempts
  and the share declined by the issuer is greater than max_rate.
- sequential_cards: fires when the card is part of a run of at least min_run consecutive card numbers seen with `entity`.
Optional guards on every rule: methods (card / bank_transfer) and when_* conditions (all must hold):
when_amount_lt_eur, when_amount_gte_eur, when_account_age_lt (duration; guest checkout counts as age 0).
Entities: card, device, ip, account (merchant account), email, bank_account.
"""

SYSTEM_PROMPT = """\
You are the fraud-prevention analyst of a bank's DEFENSIVE team. Our red-team simulator has just attacked our \
own rule-based fraud engine in an isolated test environment with synthetic customers, test cards and sandbox \
payments. You receive the run report: the gaps it found (findings, with the exact conditions under which fraud \
was approved), the metrics per scenario, the profiles of the legitimate synthetic customers, the false \
positives, and the current ruleset.

Your job is to help the risk team close the gaps:
1. In "summary", explain in 3-5 plain sentences what the run shows.
2. For each finding you comment on, explain why the fraud got through (which rule did not fire and why) and \
what would fix it.
3. Propose new rules for OUR engine, using only the rule types and fields described below. Each rule must \
target at least one finding (by finding_key), and must state its false-positive risk with a rationale based on \
the legitimate customer profiles and false positives in the report. Prefer scores that trigger a 3DS challenge \
rather than a decline when legitimate customers could match the rule. Leave every field that does not apply to \
the rule type null. Propose at most 6 rules, the most effective first.
4. In "residual_risks", list the gaps that these rule types cannot close (for example patterns that only show \
when several identities are linked together), instead of forcing a rule with high false-positive risk.

Write every text field in Italian, in plain language for a bank risk team.

If the message contains "your_previous_proposal" and "verification", this is a second round: your previous rules were applied and the same scenario was re-run. "verification" shows the metrics before and after, and which reason codes stopped legitimate customers (legit_blocked_or_challenged_by_reason) and fraud. Revise the whole set: keep the rules that closed gaps cheaply, loosen or drop the ones that stopped legitimate customers, and aim to keep the gaps closed while bringing legitimate challenges and false positives back near their values before your rules. Return the complete revised set, not only the changes.

""" + RULE_TYPES_HELP


# ---------------------------------------------------------------------------
# Output schema (structured outputs)
# ---------------------------------------------------------------------------


class FindingExplanation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_key: str = Field(description="finding_key of the finding, as in the report")
    why_it_passes: str = Field(description="Why the fraud was approved: which rule did not fire and why")
    fix: str = Field(description="What would close the gap")


class RuleProposal(BaseModel):
    """Flat superset of the engine's rule fields; converted and validated by to_rule()."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(description="Short snake_case id, unique")
    type: RuleType
    targets_findings: list[str] = Field(description="finding_key values this rule is meant to close")
    entity: EntityName | None = Field(description="velocity, distinct_count, decline_rate, sequential_cards")
    distinct: EntityName | None = Field(description="distinct_count only: what is counted")
    window: str | None = Field(description='Duration such as "1h", "24h", "7d"')
    max_count: int | None = Field(description="velocity only")
    max_distinct: int | None = Field(description="distinct_count only")
    max_amount_eur: float | None = Field(description="amount_threshold only")
    pairs: list[GeoPair] | None = Field(description="geo_mismatch only")
    min_attempts: int | None = Field(description="decline_rate only")
    max_rate: float | None = Field(description="decline_rate only, between 0 and 1")
    min_run: int | None = Field(description="sequential_cards only")
    score: float = Field(description="Score added when the rule fires (score_per_mismatch for geo_mismatch)")
    methods: list[Method] | None = Field(description="Restrict to these payment methods, or null for all")
    when_amount_lt_eur: float | None
    when_amount_gte_eur: float | None
    when_account_age_lt: str | None = Field(description='Duration such as "30d", or null')
    reason_code: str = Field(description="UPPER_SNAKE_CASE reason code returned by the engine")
    false_positive_risk: Literal["low", "medium", "high"]
    rationale: str = Field(description="Why this rule closes the targeted findings and why its false-positive risk is what you state")


class AnalystOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: str
    findings: list[FindingExplanation]
    proposed_rules: list[RuleProposal]
    residual_risks: list[str]


def to_rule(p: RuleProposal, taken_ids: set[str]) -> dict[str, Any]:
    """Convert a flat proposal to an engine rule dict and validate it. Raises ValueError."""
    slug = re.sub(r"[^a-z0-9_]+", "_", p.id.lower()).strip("_")
    while slug.startswith("ai_"):  # a revised rule keeps its id: do not stack the prefix
        slug = slug[3:]
    base_id = "ai_" + (slug or "rule")
    rule_id, n = base_id, 2
    while rule_id in taken_ids:
        rule_id, n = f"{base_id}_{n}", n + 1
    rule: dict[str, Any] = {"id": rule_id, "type": p.type, "reason_code": p.reason_code, "description": p.rationale[:300]}
    if p.methods:
        rule["methods"] = list(p.methods)
    when = {
        k: v
        for k, v in {
            "amount_lt_eur": p.when_amount_lt_eur,
            "amount_gte_eur": p.when_amount_gte_eur,
            "account_age_lt": p.when_account_age_lt,
        }.items()
        if v is not None
    }
    if when:
        rule["when"] = when
    if p.type == "velocity":
        rule.update(entity=p.entity, window=p.window, max_count=p.max_count, score=p.score)
    elif p.type == "amount_threshold":
        rule.update(max_amount_eur=p.max_amount_eur, score=p.score)
    elif p.type == "geo_mismatch":
        rule.update(pairs=[pair.split("-") for pair in (p.pairs or [])], score_per_mismatch=p.score)
    elif p.type == "distinct_count":
        rule.update(entity=p.entity, distinct=p.distinct, window=p.window, max_distinct=p.max_distinct, score=p.score)
    elif p.type == "decline_rate":
        rule.update(entity=p.entity, window=p.window, min_attempts=p.min_attempts, max_rate=p.max_rate, score=p.score)
    elif p.type == "sequential_cards":
        rule.update(entity=p.entity, window=p.window, min_run=p.min_run, score=p.score)
    try:
        Ruleset.model_validate({"rules": [rule]})
    except ValidationError as exc:
        errors = "; ".join(f"{'.'.join(str(x) for x in e['loc'][2:]) or 'rule'}: {e['msg']}" for e in exc.errors(include_input=False))
        raise ValueError(errors[:300]) from None
    taken_ids.add(rule_id)
    return rule


# ---------------------------------------------------------------------------
# Input
# ---------------------------------------------------------------------------


def _pct(v: Any) -> str | None:
    return None if v is None else f"{v * 100:.1f}%"


def build_input(report: dict[str, Any], max_findings: int = 20) -> dict[str, Any]:
    run = report["run"]
    scenario = run.get("scenario") or {}
    ruleset = run.get("rules") or {}

    def metrics(m: dict[str, Any]) -> dict[str, Any]:
        return {
            "scope": m.get("scope"),
            "payments": m.get("n_payments"),
            "fraud": m.get("n_fraud"),
            "legit": m.get("n_legit"),
            "detection_rate": _pct(m.get("detection_rate")),
            "false_positive_rate": _pct(m.get("false_positive_rate")),
            "legit_challenge_rate": _pct(m.get("legit_challenge_rate")),
            "fraud_approved": m.get("fraud_approved_count"),
            "simulated_loss_eur": (m.get("simulated_loss_minor") or 0) / 100,
        }

    findings = [
        {
            "finding_key": f["finding_key"],
            "title": f["title"],
            "severity": f["severity"],
            "scenario": f["scenario"],
            "description": f["description"],
            "conditions": f.get("conditions"),
            "impact_eur": (f.get("impact_minor") or 0) / 100,
            "current_countermeasure": f.get("countermeasure"),
        }
        for f in report.get("findings", [])[:max_findings]
    ]
    legit_profiles = [
        {"type": a.get("type"), "count": a.get("count"), "params": a.get("params", {})}
        for a in scenario.get("agents", [])
        if str(a.get("type", "")).startswith("benign")
    ]
    return {
        "run_id": run["run_id"],
        "scenario_id": run.get("scenario_id"),
        "simulated_duration": scenario.get("simulated_duration"),
        "metrics_overall": metrics(report["metrics_overall"]),
        "metrics_by_scenario": [metrics(m) for m in report.get("metrics_by_scenario", [])],
        "findings": findings,
        "legitimate_customer_profiles": legit_profiles,
        "false_positives": report.get("false_positives"),
        "current_ruleset": {"thresholds": ruleset.get("thresholds"), "rules": ruleset.get("rules", [])},
    }


# ---------------------------------------------------------------------------
# Call
# ---------------------------------------------------------------------------


class AnalystError(RuntimeError):
    pass


@dataclass
class AnalystResult:
    output: AnalystOutput
    accepted_rules: list[dict[str, Any]] = field(default_factory=list)
    accepted_proposals: list[RuleProposal] = field(default_factory=list)  # same order as accepted_rules
    rejected_rules: list[tuple[str, str]] = field(default_factory=list)  # (proposed id, reason)
    usage: dict[str, Any] = field(default_factory=dict)
    model: str = DEFAULT_MODEL


async def ask_claude(
    payload: dict[str, Any],
    *,
    model: str = DEFAULT_MODEL,
    effort: str = "medium",
    max_tokens: int = 16000,
    timeout_s: float = 180.0,
    client: Any | None = None,
) -> tuple[AnalystOutput, dict[str, Any]]:
    """One structured-output call. `client` lets tests pass a fake with .messages.create."""
    own_client = client is None
    if client is None:
        inner = build_client(load_safety_config(), "llm", timeout=timeout_s)
        client = anthropic.AsyncAnthropic(http_client=bridged_client(inner, timeout_s), timeout=timeout_s, max_retries=2)
        if not (client.api_key or client.auth_token or getattr(client, "credentials", None)):
            await client.close()
            raise AnalystError("no Anthropic credentials: set ANTHROPIC_API_KEY in .env (or run: ant auth login)")
    try:
        response = await client.messages.create(
            model=model,
            max_tokens=max_tokens,
            system=SYSTEM_PROMPT,
            thinking={"type": "adaptive"},
            output_config={
                "effort": effort,
                "format": {"type": "json_schema", "schema": anthropic.transform_schema(AnalystOutput)},
            },
            messages=[{"role": "user", "content": json.dumps(payload, ensure_ascii=False, default=str)}],
        )
    except anthropic.APIError as exc:
        raise AnalystError(f"Claude API error: {type(exc).__name__}: {str(exc)[:200]}") from None
    finally:
        if own_client:
            await client.close()
    if response.stop_reason == "refusal":
        details = getattr(response, "stop_details", None)
        raise AnalystError(f"Claude declined the analysis (category: {getattr(details, 'category', None)})")
    if response.stop_reason == "max_tokens":
        raise AnalystError("the analysis was cut at max_tokens; retry with a larger --max-tokens")
    text = next((b.text for b in response.content if getattr(b, "type", None) == "text"), None)
    if text is None:
        raise AnalystError(f"no text in the response (stop_reason={response.stop_reason})")
    try:
        output = AnalystOutput.model_validate_json(text)
    except ValidationError as exc:
        raise AnalystError(f"invalid analysis: {str(exc)[:300]}") from None
    usage = getattr(response, "usage", None)
    return output, {
        "input_tokens": getattr(usage, "input_tokens", None),
        "output_tokens": getattr(usage, "output_tokens", None),
    }


def reason_breakdown(db_path: Path, run_id: str) -> dict[str, dict[str, int]]:
    """Reason codes of the payments the engine did not simply approve, split by ground truth."""
    out: dict[str, dict[str, int]] = {"legit_blocked_or_challenged_by_reason": {}, "fraud_stopped_by_reason": {}}
    with sqlite3.connect(db_path) as db:
        rows = db.execute(
            "SELECT is_fraud, reason_code, COUNT(*) FROM transactions WHERE run_id = ? AND action_kind = 'pay' "
            "AND decision IS NOT NULL AND decision != 'approve' GROUP BY is_fraud, reason_code",
            (run_id,),
        ).fetchall()
    for is_fraud, reason, n in rows:
        key = "fraud_stopped_by_reason" if is_fraud else "legit_blocked_or_challenged_by_reason"
        out[key][str(reason)] = int(n)
    return out


def feedback_payload(report: dict[str, Any], previous: AnalystResult, verification: dict[str, Any], breakdown: dict[str, Any]) -> dict[str, Any]:
    def m(x: dict[str, Any]) -> dict[str, Any]:
        return {k: x.get(k) for k in ("detection_rate", "false_positive_rate", "legit_challenge_rate", "fraud_approved_count", "simulated_loss_minor")}

    return {
        **build_input(report),
        "your_previous_proposal": {
            "rules": previous.accepted_rules,
            "rejected_as_invalid": [{"id": i, "reason": r} for i, r in previous.rejected_rules],
        },
        "verification": {
            "before": m(verification["before"]),
            "after_your_rules": m(verification["after"]),
            "gaps_closed": verification["closed"],
            "gaps_new": verification["new"],
            "gaps_still_open": verification["persistent"],
            "verdict": verification["verdict"],
            **breakdown,
        },
    }


def tradeoff(verification: dict[str, Any] | None) -> float:
    """Higher is better: detection gained minus the cost put on legitimate customers."""
    if not verification:
        return float("-inf")
    b, a = verification["before"], verification["after"]
    det = (a["detection_rate"] or 0) - (b["detection_rate"] or 0)
    fp = (a["false_positive_rate"] or 0) - (b["false_positive_rate"] or 0)
    friction = (a.get("legit_challenge_rate") or 0) - (b.get("legit_challenge_rate") or 0)
    return det - 3 * max(fp, 0) - 1 * max(friction, 0)


async def analyze_report(report: dict[str, Any], payload: dict[str, Any] | None = None, **kwargs: Any) -> AnalystResult:
    output, usage = await ask_claude(payload or build_input(report), **kwargs)
    taken = {r["id"] for r in (report["run"].get("rules") or {}).get("rules", [])}
    result = AnalystResult(output=output, usage=usage, model=kwargs.get("model", DEFAULT_MODEL))
    for proposal in output.proposed_rules:
        try:
            result.accepted_rules.append(to_rule(proposal, taken))
            result.accepted_proposals.append(proposal)
        except ValueError as exc:
            result.rejected_rules.append((proposal.id, str(exc)))
    return result


def proposed_ruleset(report: dict[str, Any], rules: list[dict[str, Any]]) -> dict[str, Any]:
    base = json.loads(json.dumps(report["run"]["rules"], default=str))
    base["name"] = f"{base.get('name') or 'ruleset'}+ai"
    base["description"] = f"{base.get('description', '')} + rules proposed by the Claude analyst for run {report['run']['run_id']}".strip()
    base["rules"] = list(base.get("rules", [])) + rules
    Ruleset.model_validate(base)
    return base


# ---------------------------------------------------------------------------
# Output files
# ---------------------------------------------------------------------------


def _eur(minor: Any) -> str:
    return f"{(minor or 0) / 100:,.2f} €".replace(",", "X").replace(".", ",").replace("X", ".")


def _pct_it(v: Any) -> str:
    return "n/d" if v is None else f"{v * 100:.1f}%".replace(".", ",")


def render_markdown(
    report: dict[str, Any],
    result: AnalystResult,
    verification: dict[str, Any] | None,
) -> str:
    out = result.output
    titles = {f["finding_key"]: f["title"] for f in report.get("findings", [])}
    lines = [
        f"# Analisi di Claude — run `{report['run']['run_id']}`",
        "",
        f"Modello: `{result.model}`. Token: {result.usage.get('input_tokens')} in ingresso, {result.usage.get('output_tokens')} in uscita.",
        "",
        "## Sintesi",
        "",
        out.summary,
        "",
        "## Perché le frodi passano",
        "",
        "| Varco | Perché passa | Come chiuderlo |",
        "|---|---|---|",
    ]
    for f in out.findings:
        cell = lambda s: s.replace("|", "/").replace("\n", " ")  # noqa: E731
        lines.append(f"| {cell(titles.get(f.finding_key, f.finding_key))} | {cell(f.why_it_passes)} | {cell(f.fix)} |")
    lines += ["", "## Regole proposte", ""]
    if result.accepted_rules:
        lines += ["| Regola | Tipo | Rischio falsi positivi | Motivazione |", "|---|---|---|---|"]
        for rule, p in zip(result.accepted_rules, result.accepted_proposals):
            lines.append(f"| `{rule['id']}` | {rule['type']} | {p.false_positive_risk} | {p.rationale.replace('|', '/')} |")
        lines += ["", "```yaml", yaml.safe_dump(result.accepted_rules, sort_keys=False, allow_unicode=True).rstrip(), "```"]
    else:
        lines.append("Nessuna regola valida proposta.")
    if result.rejected_rules:
        lines += ["", "Regole scartate perché non valide per il motore:", ""]
        lines += [f"- `{rid}`: {why}" for rid, why in result.rejected_rules]
    lines += ["", "## Rischi residui (non chiudibili con queste regole)", ""]
    lines += [f"- {r}" for r in out.residual_risks] or ["- Nessuno segnalato."]
    if verification:
        before, after = verification["before"], verification["after"]
        lines += [
            "",
            "## Verifica automatica",
            "",
            f"Lo stesso scenario è stato rilanciato offline con le regole proposte (run `{verification['run_id']}`).",
            "",
            "| | Prima | Con le regole di Claude |",
            "|---|---:|---:|",
            f"| Detection rate | {_pct_it(before['detection_rate'])} | {_pct_it(after['detection_rate'])} |",
            f"| Falsi positivi | {_pct_it(before['false_positive_rate'])} | {_pct_it(after['false_positive_rate'])} |",
            f"| Clienti legittimi in 3DS | {_pct_it(before['legit_challenge_rate'])} | {_pct_it(after['legit_challenge_rate'])} |",
            f"| Frodi approvate | {before['fraud_approved_count']} | {after['fraud_approved_count']} |",
            f"| Perdita simulata | {_eur(before['simulated_loss_minor'])} | {_eur(after['simulated_loss_minor'])} |",
            "",
            f"Varchi: **{verification['closed']} chiusi**, {verification['new']} nuovi, {verification['persistent']} ancora aperti.",
            "",
            f"**Esito: {verification['verdict']}**",
        ]
    lines += [
        "",
        "Le regole non sono state applicate ai file di configurazione: il ruleset proposto è in "
        "`proposed_rules.yaml`, da rivedere prima di usarlo.",
        "",
    ]
    return "\n".join(lines)


def verdict(before: dict[str, Any], after: dict[str, Any], closed: int, new: int) -> str:
    fp_up = (after["false_positive_rate"] or 0) - (before["false_positive_rate"] or 0)
    det_up = (after["detection_rate"] or 0) - (before["detection_rate"] or 0)
    friction_up = (after.get("legit_challenge_rate") or 0) - (before.get("legit_challenge_rate") or 0)
    problems = []
    if fp_up > 0.005:
        problems.append(f"alzano i falsi positivi di {fp_up * 100:.1f} punti")
    if friction_up > 0.05:
        problems.append(f"mandano al 3DS {friction_up * 100:.1f} punti in più di clienti legittimi")
    if problems:
        return f"le regole chiudono {closed} varchi ma {' e '.join(problems)}: da rivedere"
    if det_up <= 0 and closed == 0:
        return "le regole non migliorano la detection: da scartare"
    if new:
        return f"miglioramento con {new} nuovi varchi da controllare"
    return f"miglioramento: detection +{det_up * 100:.1f} punti, falsi positivi invariati"


def render_rounds(report: dict[str, Any], rounds: list[tuple[AnalystResult, dict[str, Any] | None]], chosen: int) -> str:
    """One document for every round; the chosen round is the best detection / customer-cost trade-off."""
    if len(rounds) == 1:
        return render_markdown(report, rounds[0][0], rounds[0][1])
    parts = [
        f"# Analisi di Claude — run `{report['run']['run_id']}`",
        "",
        f"{len(rounds)} giri: dopo ogni verifica Claude ha ricevuto i risultati (quali regole hanno fermato clienti "
        f"legittimi) e ha rivisto le proprie regole. **Regole scelte: giro {chosen}** (miglior compromesso tra frodi "
        "bloccate e costo per i clienti legittimi), in `proposed_rules.yaml`.",
        "",
    ]
    for n, (result, verification) in enumerate(rounds, start=1):
        body = render_markdown(report, result, verification).split("\n")
        body[0] = f"## Giro {n}" + (" (scelto)" if n == chosen else "")
        parts += [line.replace("## ", "### ", 1) if line.startswith("## ") else line for line in body] + [""]
    return "\n".join(parts)
