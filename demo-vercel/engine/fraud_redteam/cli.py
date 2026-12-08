"""fraud-redteam command line.

Exit codes for `run`: 0 ok, 1 expectations failed, 2 run truncated (budget / kill switch),
3 run failed or refused (safety violation, configuration error).
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from pathlib import Path
from typing import Annotated, Any

import typer

from fraud_redteam.models import MetricSet

app = typer.Typer(add_completion=False, no_args_is_help=True, help="Defensive multi-agent fraud red team.")

RunsRoot = Annotated[Path, typer.Option("--runs-root", help="Folder with run outputs and redteam.sqlite")]


def _utf8_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass


@app.callback()
def _startup(verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Debug logging")] = False) -> None:
    _utf8_console()
    from dotenv import load_dotenv

    load_dotenv()
    # Run warnings are printed from RunResult; plain logging shows only errors unless --verbose.
    logging.basicConfig(level=logging.DEBUG if verbose else logging.ERROR, format="%(levelname)s %(name)s: %(message)s")


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def _print_metrics(m: MetricSet) -> None:
    typer.echo(f"Payments: {m.n_payments} (fraud {m.n_fraud}, legit {m.n_legit})")
    typer.echo(
        f"Detection rate: {_pct(m.detection_rate)}   False positive rate: {_pct(m.false_positive_rate)}"
        f"   Legit challenged: {_pct(m.legit_challenge_rate)}   Precision: {_pct(m.precision)}"
    )
    typer.echo(
        f"Fraud approved: {m.fraud_approved_count} (simulated loss EUR {m.simulated_loss_minor / 100:.2f})"
        f"   Live sandbox settlements: {m.live_settlements}"
    )
    score = "n/a" if m.protection_score is None else f"{m.protection_score:.1f}/100"
    typer.echo(
        f"Protection score: {score}   Fraud that got through: EUR {m.simulated_loss_minor / 100:.2f}"
        f"   Good customers turned away: EUR {m.legit_blocked_amount_minor / 100:.2f}"
        f"   Honest sales challenged (3DS): EUR {m.legit_challenged_amount_minor / 100:.2f}"
    )


def _print_paths(paths: dict[str, Path]) -> None:
    for kind, path in paths.items():
        typer.echo(f"  {kind}: {path}")


def _fail(message: str, code: int = 3) -> None:
    typer.echo(f"ERROR: {message}", err=True)
    raise typer.Exit(code)


@app.command()
def run(
    scenario: Annotated[Path, typer.Argument(help="Scenario YAML file", exists=True, dir_okay=False)],
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Send nothing: every request goes to a dry-run adapter")] = False,
    target: Annotated[str | None, typer.Option("--target", help="Override the scenario target (must be allowlisted)")] = None,
    offline: Annotated[bool, typer.Option("--offline", help="No live Stripe / OBP calls: simulated settlement only")] = False,
    rules: Annotated[Path | None, typer.Option("--rules", help="Use this fraud ruleset instead of the scenario's (e.g. config/fraud_rules_hardened.yaml)", exists=True, dir_okay=False)] = None,
    runs_root: RunsRoot = Path("runs"),
) -> None:
    """Run a scenario and write its report."""
    from fraud_redteam.orchestrator.runner import run_scenario

    try:
        result = asyncio.run(
            run_scenario(scenario, dry_run=dry_run, runs_root=runs_root, target_override=target, offline=offline, rules_override=rules)
        )
    except Exception as exc:  # noqa: BLE001 - refused before the run started
        from fraud_redteam.safety.audit import redact

        _fail(f"run refused: {type(exc).__name__}: {redact(str(exc))}")
        return

    typer.echo(f"Run {result.run_id}  status={result.status}  stop={result.stop_reason}  records={result.n_records}")
    if result.metrics is not None:
        _print_metrics(result.metrics)
    if result.expectations_passed is None:
        typer.echo("Expectations: n/a")
    else:
        typer.echo(f"Expectations: {'PASSED' if result.expectations_passed else 'FAILED'}")
        for failure in result.expectation_failures:
            typer.echo(f"  - {failure}")
    typer.echo(f"Run folder: {result.run_dir}")
    if result.report_paths:
        typer.echo("Report:")
        _print_paths(result.report_paths)
    for w in result.warnings:
        typer.echo(f"WARNING: {w}", err=True)
    if result.status == "failed":
        _fail(result.error or "run failed")
    if result.status == "truncated":
        raise typer.Exit(2)
    if result.expectations_passed is False:
        raise typer.Exit(1)


@app.command()
def report(
    run_id: Annotated[str | None, typer.Argument(help="Run id (latest when omitted)")] = None,
    runs_root: RunsRoot = Path("runs"),
) -> None:
    """Rebuild a run's report from the database."""
    from fraud_redteam.orchestrator.runner import rebuild_report

    try:
        rep, paths = rebuild_report(run_id, runs_root)
    except Exception as exc:  # noqa: BLE001
        _fail(f"{type(exc).__name__}: {exc}")
        return
    typer.echo(f"Run {rep.run.run_id}  status={rep.run.status}  findings={len(rep.findings)}")
    _print_metrics(rep.metrics_overall)
    typer.echo("Report:")
    _print_paths(paths)


@app.command()
def compare(
    run_a: Annotated[str, typer.Argument(help="Baseline run id")],
    run_b: Annotated[str, typer.Argument(help="New run id")],
    runs_root: RunsRoot = Path("runs"),
) -> None:
    """Compare two runs (findings closed / new / persistent, metric deltas)."""
    from fraud_redteam.orchestrator.runner import compare_runs

    try:
        cmp, paths = compare_runs(run_a, run_b, runs_root)
    except Exception as exc:  # noqa: BLE001
        _fail(f"{type(exc).__name__}: {exc}")
        return
    counts: dict[str, int] = {}
    for item in cmp.findings:
        counts[item.state] = counts.get(item.state, 0) + 1
    typer.echo(
        f"{run_a} -> {run_b}: closed {counts.get('closed', 0)}, new {counts.get('new', 0)},"
        f" persistent {counts.get('persistent', 0)}"
    )
    d = cmp.metric_deltas.get("overall", {})

    def _fmt(name: str, eur: bool = False) -> str:
        v = d.get(name)
        if v is None:
            return "n/a"
        return f"{v / 100:+.2f} EUR" if eur else f"{v:+.1f}"

    typer.echo(
        f"Deltas (B - A): protection score {_fmt('protection_score')}, fraud that got through "
        f"{_fmt('simulated_loss_minor', True)}, good customers turned away {_fmt('legit_blocked_amount_minor', True)},"
        f" honest sales challenged {_fmt('legit_challenged_amount_minor', True)}"
    )
    for item in cmp.findings:
        typer.echo(f"  [{item.state}] {item.title}")
    typer.echo("Comparison:")
    _print_paths(paths)


def _scenario_file_of(run_dir: Path) -> Path | None:
    audit = run_dir / "audit.jsonl"
    if not audit.exists():
        return None
    with open(audit, encoding="utf-8") as fh:
        for line in fh:
            event = json.loads(line)
            if event.get("event_type") == "run_start" and event.get("scenario_file"):
                return Path(event["scenario_file"])
    return None


@app.command()
def analyze(
    run_id: Annotated[str | None, typer.Argument(help="Run id (latest when omitted)")] = None,
    model: Annotated[str, typer.Option("--model", help="Claude model of the analyst")] = "claude-haiku-5-5",
    effort: Annotated[str, typer.Option("--effort", help="low | medium | high")] = "medium",
    max_tokens: Annotated[int, typer.Option("--max-tokens")] = 16000,
    rounds: Annotated[int, typer.Option("--rounds", min=1, max=4, help="Rounds: after each verification Claude revises its rules")] = 2,
    verify: Annotated[bool, typer.Option("--verify/--no-verify", help="Re-run the scenario offline with the proposed rules and compare")] = True,
    scenario: Annotated[Path | None, typer.Option("--scenario", help="Scenario to re-run (default: the one of the run)", exists=True, dir_okay=False)] = None,
    runs_root: RunsRoot = Path("runs"),
) -> None:
    """Claude as defensive analyst: explains the gaps of a run, proposes rules, verifies and revises them."""
    import yaml

    from fraud_redteam.analysis import llm_analyst as la
    from fraud_redteam.orchestrator.runner import compare_runs, rebuild_report, run_scenario

    try:
        rep, _ = rebuild_report(run_id, runs_root)
    except Exception as exc:  # noqa: BLE001
        _fail(f"{type(exc).__name__}: {exc}")
        return
    report_data = rep.model_dump(mode="json")
    rid = report_data["run"]["run_id"]
    out_dir = Path(runs_root) / rid / "analyst"
    out_dir.mkdir(parents=True, exist_ok=True)
    scenario_path = scenario or _scenario_file_of(Path(runs_root) / rid)
    if verify and (scenario_path is None or not Path(scenario_path).exists()):
        typer.echo("WARNING: scenario file of the run not found, verification skipped (use --scenario)", err=True)
        verify = False
    typer.echo(f"Analyst: {model} on run {rid} ({len(report_data.get('findings', []))} findings), up to {rounds} round(s)")

    def _ruleset_file(result: Any, n: int) -> Path:
        path = out_dir / f"proposed_rules_round{n}.yaml"
        path.write_text(
            yaml.safe_dump(la.proposed_ruleset(report_data, result.accepted_rules), sort_keys=False, allow_unicode=True),
            encoding="utf-8",
        )
        return path

    async def _verify(result: Any, n: int) -> dict[str, Any] | None:
        rerun = await run_scenario(Path(scenario_path), runs_root=runs_root, offline=True, rules_override=_ruleset_file(result, n))
        if rerun.metrics is None:
            typer.echo(f"WARNING: verification run {rerun.run_id} produced no metrics ({rerun.status})", err=True)
            return None
        cmp, _ = compare_runs(rid, rerun.run_id, runs_root)
        counts = {s: sum(1 for f in cmp.findings if f.state == s) for s in ("closed", "new", "persistent")}
        before = report_data["metrics_overall"]
        after = rerun.metrics.model_dump(mode="json")
        return {"run_id": rerun.run_id, "before": before, "after": after, **counts,
                "verdict": la.verdict(before, after, counts["closed"], counts["new"])}

    async def _go() -> list[tuple[Any, dict[str, Any] | None]]:
        done: list[tuple[Any, dict[str, Any] | None]] = []
        payload = None
        for n in range(1, rounds + 1):
            result = await la.analyze_report(report_data, payload=payload, model=model, effort=effort, max_tokens=max_tokens)
            verification = await _verify(result, n) if verify and result.accepted_rules else None
            done.append((result, verification))
            _echo_round(n, result, verification)
            if verification is None or verification["verdict"].startswith("miglioramento"):
                break
            breakdown = la.reason_breakdown(Path(runs_root) / "redteam.sqlite", verification["run_id"])
            payload = la.feedback_payload(report_data, result, verification, breakdown)
        return done

    try:
        done = asyncio.run(_go())
    except la.AnalystError as exc:
        _fail(str(exc))
        return

    best_n = max(range(len(done)), key=lambda i: la.tradeoff(done[i][1])) + 1 if verify else len(done)
    best, best_ver = done[best_n - 1]
    if best.accepted_rules:
        (out_dir / "proposed_rules.yaml").write_text(
            yaml.safe_dump(la.proposed_ruleset(report_data, best.accepted_rules), sort_keys=False, allow_unicode=True),
            encoding="utf-8",
        )
    (out_dir / "analyst.json").write_text(
        json.dumps(
            {
                "model": model,
                "chosen_round": best_n,
                "rounds": [
                    {
                        "usage": r.usage,
                        "output": r.output.model_dump(mode="json"),
                        "accepted_rules": r.accepted_rules,
                        "rejected_rules": r.rejected_rules,
                        "verification": v,
                    }
                    for r, v in done
                ],
            },
            ensure_ascii=False,
            indent=2,
            default=str,
        ),
        encoding="utf-8",
    )
    (out_dir / "analyst.md").write_text(la.render_rounds(report_data, done, best_n), encoding="utf-8")
    typer.echo(f"Chosen: round {best_n}" + (f" ({best_ver['verdict']})" if best_ver else ""))
    typer.echo(f"Analysis: {out_dir / 'analyst.md'}")


def _echo_round(n: int, result: Any, verification: dict[str, Any] | None) -> None:
    typer.echo(f"--- round {n}: {len(result.accepted_rules)} valid rules, {len(result.rejected_rules)} rejected")
    if n == 1:
        typer.echo(result.output.summary)
    for rule in result.accepted_rules:
        typer.echo(f"  + {rule['id']} ({rule['type']})")
    for rule_id, why in result.rejected_rules:
        typer.echo(f"  - {rule_id}: {why}")
    if verification:
        b, a = verification["before"], verification["after"]
        typer.echo(
            f"  verification {verification['run_id']}: detection {_pct(b['detection_rate'])} -> {_pct(a['detection_rate'])},"
            f" false positives {_pct(b['false_positive_rate'])} -> {_pct(a['false_positive_rate'])},"
            f" legit in 3DS {_pct(b['legit_challenge_rate'])} -> {_pct(a['legit_challenge_rate'])},"
            f" loss EUR {b['simulated_loss_minor'] / 100:.2f} -> {a['simulated_loss_minor'] / 100:.2f};"
            f" gaps closed {verification['closed']}, new {verification['new']}, open {verification['persistent']}"
        )
        typer.echo(f"  verdict: {verification['verdict']}")


@app.command()
def showcase(
    runs_root: RunsRoot = Path("runs"),
    open_report: Annotated[bool, typer.Option("--open/--no-open", help="Open the last comparison in the browser")] = True,
) -> None:
    """One-command demo, offline and deterministic: baseline vs hardened rules on the classic and the
    agentic scenarios, with score, fraud euros, lost sales and holes closed / new / persistent."""
    import time

    from fraud_redteam.orchestrator.showcase import run_showcase, summary_lines

    start = time.perf_counter()
    try:
        results = asyncio.run(run_showcase(runs_root))
    except Exception as exc:  # noqa: BLE001
        _fail(f"showcase failed: {type(exc).__name__}: {exc}")
        return
    for line in summary_lines(results):
        typer.echo(line)
    typer.echo(f"Done in {time.perf_counter() - start:.0f} s (offline, fixed seeds).")
    html = results[-1].compare_html if results else None
    if open_report and html is not None:
        import webbrowser

        webbrowser.open(Path(html).resolve().as_uri())


@app.command()
def stop(
    run_id: Annotated[str | None, typer.Argument(help="Run id (every running run when omitted)")] = None,
    runs_root: RunsRoot = Path("runs"),
) -> None:
    """Kill switch: stop a run (or every running run) before its next request."""
    from fraud_redteam.safety.control import request_stop

    stopped = request_stop(run_id, runs_root)
    if not stopped:
        typer.echo("No running run found.")
        return
    for rid in stopped:
        typer.echo(f"STOP written for {rid}")


@app.command()
def serve(
    port: Annotated[int, typer.Option("--port", help="Port on 127.0.0.1 (8000 is the allowlisted one)")] = 8000,
    stripe: Annotated[bool, typer.Option("--stripe", help="Settle approved card payments on Stripe test mode")] = False,
    obp: Annotated[bool, typer.Option("--obp", help="Settle approved bank transfers on the OBP sandbox")] = False,
    max_live: Annotated[int, typer.Option("--max-live", help="Live sandbox calls per rail")] = 10,
) -> None:
    """Serve the mock checkout over HTTP on 127.0.0.1 (target mock-http)."""
    import uvicorn

    from fraud_redteam.mock_checkout.app import create_app
    from fraud_redteam.models import RailConfig, SettlementConfig
    from fraud_redteam.safety.allowlist import load_safety_config
    from fraud_redteam.safety.preflight import preflight

    preflight()
    router = None
    if stripe or obp:
        from fraud_redteam.orchestrator.settlement_setup import build_settlement

        settlement = SettlementConfig(
            stripe=RailConfig(enabled=stripe, max_live_calls=max_live),
            obp=RailConfig(enabled=obp, max_live_calls=max_live),
        )
        router, _clients = build_settlement(
            load_safety_config(), settlement, warn=lambda m: typer.echo(f"WARNING: {m}", err=True)
        )
    uvicorn.run(create_app(router), host="127.0.0.1", port=port)


def _print_json(data: Any) -> None:
    from fraud_redteam.safety.audit import redact

    typer.echo(json.dumps(redact(data), indent=2, default=str, ensure_ascii=False))


@app.command("stripe-check")
def stripe_check() -> None:
    """Smoke test of the Stripe test-mode connection (test key only)."""
    from fraud_redteam.orchestrator.settlement_setup import STRIPE_BASE_URL, stripe_secret_key
    from fraud_redteam.safety.allowlist import build_client, load_safety_config
    from fraud_redteam.safety.preflight import preflight
    from fraud_redteam.settlement.stripe_rail import stripe_smoke

    preflight()

    async def _go() -> dict[str, Any]:
        key = stripe_secret_key()
        async with build_client(load_safety_config(), "stripe", base_url=STRIPE_BASE_URL) as client:
            return await stripe_smoke(client, key)

    try:
        _print_json(asyncio.run(_go()))
    except Exception as exc:  # noqa: BLE001
        from fraud_redteam.safety.audit import redact

        _fail(f"Stripe check failed: {type(exc).__name__}: {redact(str(exc))}")


@app.command("obp-check")
def obp_check() -> None:
    """Smoke test of the Open Bank Project sandbox connection (DirectLogin)."""
    from fraud_redteam.orchestrator.settlement_setup import obp_base_url
    from fraud_redteam.safety.allowlist import build_client, load_safety_config
    from fraud_redteam.safety.preflight import preflight

    preflight()
    try:
        from fraud_redteam.settlement.obp_rail import OBPSettings, obp_smoke
    except ImportError as exc:
        _fail(f"OBP rail not available yet: {exc}")
        return

    async def _go() -> dict[str, Any]:
        settings = OBPSettings.from_env()
        base_url = getattr(settings, "base_url", None) or obp_base_url()
        async with build_client(load_safety_config(), "obp", base_url=base_url) as client:
            return await obp_smoke(client, settings)

    try:
        _print_json(asyncio.run(_go()))
    except Exception as exc:  # noqa: BLE001
        from fraud_redteam.safety.audit import redact

        _fail(f"OBP check failed: {type(exc).__name__}: {redact(str(exc))}")


@app.command("obp-setup")
def obp_setup_cmd(
    bank: Annotated[str, typer.Option("--bank", help="Sandbox bank where the accounts are created")] = "test-bank",
    total: Annotated[int, typer.Option("--total", min=2, max=5, help="Accounts the sandbox user should own (1 merchant + payers)")] = 3,
) -> None:
    """Create the missing OBP sandbox accounts (zero balance) used by the OBP rail."""
    from fraud_redteam.safety.allowlist import build_client, load_safety_config
    from fraud_redteam.safety.preflight import preflight
    from fraud_redteam.settlement.obp_rail import OBPSettings, obp_setup

    preflight()

    async def _go() -> dict[str, Any]:
        settings = OBPSettings.from_env()
        async with build_client(load_safety_config(), "obp", base_url=settings.base_url) as client:
            return await obp_setup(client, settings, bank, total)

    try:
        _print_json(asyncio.run(_go()))
    except Exception as exc:  # noqa: BLE001
        from fraud_redteam.safety.audit import redact

        _fail(f"OBP setup failed: {type(exc).__name__}: {redact(str(exc))}")


@app.command()
def agents() -> None:
    """List the registered agent types."""
    from fraud_redteam.orchestrator.scenario import load_agent_registry

    registry, warnings = load_agent_registry()
    if not registry:
        typer.echo("No agent types registered.")
    for name in sorted(registry):
        cls = registry[name]
        kind = "fraud" if getattr(cls, "is_fraud", False) else "legit"
        typer.echo(f"{name:<24} {kind:<6} {getattr(cls, 'persona', '')} - {getattr(cls, 'strategy', '')}")
    for w in warnings:
        typer.echo(f"WARNING: {w}", err=True)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
