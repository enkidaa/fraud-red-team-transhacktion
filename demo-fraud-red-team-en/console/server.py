"""Fraud Red Team console: a small local server for the live demo.

Start:  uv run python console/server.py      (opens http://127.0.0.1:8600)

Reads the real runs from runs/ (report.json + redteam.sqlite) and starts new runs with the
`fraud-redteam` CLI. Listens on 127.0.0.1 only.
"""

from __future__ import annotations

import json
import re
import sqlite3
import subprocess
import threading
import webbrowser
from pathlib import Path

import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
RUNS = ROOT / "runs"
DB = RUNS / "redteam.sqlite"
SCENARIOS = ROOT / "config" / "scenarios"
RULES = ROOT / "config"
RUN_ID = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$")
FIELDS = (
    "seq,payment_id,agent_id,agent_type,sim_ts,method,amount_minor,card_bin,card_last4,card_country,"
    "ip,ip_country,shipping_country,device_ref,account_ref,decision,reason_code,three_ds_passed,final_status,"
    "settlement_rail,settlement_status,settlement_ref,settlement_live,is_fraud"
)

app = FastAPI(title="Fraud Red Team console")


@app.get("/")
def index() -> FileResponse:
    return FileResponse(HERE / "simple.html")


@app.get("/completa")
def full() -> FileResponse:
    return FileResponse(HERE / "index.html")


@app.get("/api/options")
def options() -> dict:
    return {
        "scenarios": sorted(p.name for p in SCENARIOS.glob("*.yaml")),
        "rules": sorted(p.name for p in RULES.glob("fraud_rules*.yaml")),
    }


@app.get("/api/runs")
def runs() -> list[dict]:
    out = []
    for p in sorted(RUNS.glob("*/report.json"), reverse=True):
        try:
            j = json.loads(p.read_text())
        except Exception:
            continue
        r, m = j["run"], j["metrics_overall"]
        out.append({
            "run_id": r["run_id"], "scenario": r["scenario_id"], "rules": (r.get("rules") or {}).get("name", "?"),
            "detection": m["detection_rate"], "fp": m["false_positive_rate"], "live": m.get("live_settlements", 0),
            "passed": j.get("expectations_passed", True),
        })
    return out


@app.get("/api/run/{run_id}")
def run(run_id: str) -> dict:
    if not RUN_ID.match(run_id) or not (RUNS / run_id / "report.json").exists():
        raise HTTPException(404, "run not found")
    rep = json.loads((RUNS / run_id / "report.json").read_text())
    with sqlite3.connect(DB) as c:
        c.row_factory = sqlite3.Row
        rows = c.execute(
            f"select {FIELDS} from transactions where run_id=? and action_kind='pay' order by seq", (run_id,)
        ).fetchall()
    return {"report": rep, "tx": [dict(r) for r in rows]}


class Launch(BaseModel):
    scenario: str
    rules: str
    live: bool = False


@app.post("/api/launch")
def launch(req: Launch) -> dict:
    scen, rules = SCENARIOS / req.scenario, RULES / req.rules
    if scen.parent != SCENARIOS or not scen.exists() or rules.parent != RULES or not rules.exists():
        raise HTTPException(400, "invalid scenario or rules")
    cmd = ["uv", "run", "fraud-redteam", "run", str(scen), "--rules", str(rules)]
    if not req.live:
        cmd.append("--offline")
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=600)
    m = re.search(r"Run (\S+)\s+status=", p.stdout)
    if not m:
        raise HTTPException(500, (p.stdout + p.stderr)[-1500:])
    return {"run_id": m.group(1), "log": p.stdout[-1500:]}


if __name__ == "__main__":
    threading.Timer(1.2, lambda: webbrowser.open("http://127.0.0.1:8600")).start()
    uvicorn.run(app, host="127.0.0.1", port=8600, log_level="warning")
