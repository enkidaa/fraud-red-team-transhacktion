"""Real offline run of the Fraud Red Team engine on every Launch (synthetic data, ~4 s)."""
import json, os, re, sqlite3, sys, tempfile
from http.server import BaseHTTPRequestHandler
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine"))
CFG = ROOT / "engine" / "config"
FIELDS = ("seq,payment_id,agent_id,agent_type,sim_ts,method,amount_minor,card_bin,card_last4,card_country,"
          "ip,ip_country,shipping_country,device_ref,account_ref,decision,reason_code,three_ds_passed,final_status,"
          "settlement_rail,settlement_status,settlement_ref,settlement_live,is_fraud")


def run_attack(rules_name: str) -> dict:
    from typer.testing import CliRunner
    from fraud_redteam.cli import app
    rules = CFG / rules_name
    if rules.parent != CFG or not rules.exists() or not rules_name.startswith("fraud_rules"):
        raise ValueError("invalid rules")
    root = Path(tempfile.mkdtemp())
    os.chdir(ROOT / "engine")  # the engine reads config/ relative to the cwd
    res = CliRunner().invoke(app, ["run", str(CFG / "scenarios" / "demo.yaml"), "--rules", str(rules),
                                   "--offline", "--runs-root", str(root)])
    m = re.search(r"Run (\S+)\s+status=", res.output)
    if not m:
        raise RuntimeError(res.output[-500:])
    rid = m.group(1)
    if not (root / rid / "report.json").exists():
        raise RuntimeError(f"{os.listdir(root)} | {os.listdir(root / rid) if (root / rid).exists() else 'no dir'} | {res.output[-300:]} | {(root / rid / 'audit.jsonl').read_text()[-900:]}")
    report = json.loads((root / rid / "report.json").read_text())
    with sqlite3.connect(root / "redteam.sqlite") as c:
        c.row_factory = sqlite3.Row
        tx = [dict(r) for r in c.execute(
            f"select {FIELDS} from transactions where run_id=? and action_kind='pay' order by seq", (rid,))]
    return {"run_id": rid, "log": res.output[-1500:], "data": {"report": report, "tx": tx}}


class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))) or b"{}")
            out, code = run_attack(body.get("rules", "fraud_rules.yaml")), 200
        except Exception as e:  # noqa: BLE001
            out, code = {"error": str(e)[:500]}, 500
        raw = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
