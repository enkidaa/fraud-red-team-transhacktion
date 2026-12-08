"""The guardian sits between any payer (human app or AI agent) and the bank.

    guardian.check(payment) -> {"decision": "allow"|"confirm"|"block", "risk": 0..1, "reasons": [...]}
    guardian.pay(payment, user_approved=False) -> same, plus "transaction" if the bank executed it

The bank only needs: history(user_id), spent_today(user_id, ts), make_payment(payment).
"""
import json
from pathlib import Path

import joblib

from guardian.features import explain, features_for, normalize_payment
from guardian.risk_model import RiskModel
from guardian.rules import Policy, check_rules

SEVERITY = {"allow": 0, "confirm": 1, "block": 2}
AGENT_STRICTNESS = 0.8  # AI-agent payments use thresholds 20% lower than human ones


class Guardian:
    def __init__(self, model: RiskModel, bank, policy: Policy | None = None, log_path: str | None = "decisions.jsonl"):
        self.model, self.bank = model, bank
        self.policy = policy or Policy()
        self.log_path = Path(log_path) if log_path else None

    @classmethod
    def load(cls, bank, path: str = "models/risk_model.joblib", **kwargs) -> "Guardian":
        return cls(joblib.load(path), bank, **kwargs)

    def check(self, payment: dict) -> dict:
        payment = normalize_payment(payment)
        row = features_for(payment, self.bank.history(payment["user_id"]))
        risk = float(self.model.score(row)[0])
        decision = self.model.decide(risk, AGENT_STRICTNESS if payment["is_agent"] else 1.0)

        hits = check_rules(payment, self.bank.spent_today(payment["user_id"], payment["ts"]), self.policy)
        for rule_decision, _ in hits:
            if SEVERITY[rule_decision] > SEVERITY[decision]:
                decision = rule_decision

        reasons = [reason for _, reason in hits]
        if decision != "allow":
            reasons += explain(row.iloc[0])
        result = {"decision": decision, "risk": round(risk, 3), "reasons": reasons}
        self._log(payment, result)
        return result

    def pay(self, payment: dict, user_approved: bool = False) -> dict:
        """Executes the payment if allowed, or if it needed confirmation and the user approved it."""
        result = self.check(payment)
        if result["decision"] == "allow" or (result["decision"] == "confirm" and user_approved):
            result["transaction"] = self.bank.make_payment(payment)
        return result

    def _log(self, payment: dict, result: dict) -> None:
        if self.log_path:
            with self.log_path.open("a") as f:
                f.write(json.dumps({"payment": payment, **result}, default=str) + "\n")
