"""Open Bank Project sandbox, behind the same interface as MockBank.

Money really moves on OBP: balance and payments go through the sandbox API (Direct Login auth).
The spending profile the risk model needs comes from synthetic history, because a fresh sandbox
account has none.
shortcut: profile = synthetic history + payments made in this session; switch history() to read
OBP transactions once the account has a few weeks of real activity.

Endpoints and auth header format checked against the sandbox's own resource docs and glossary
("Authentication: Direct Login").
"""
import json
import os

import pandas as pd
import requests

from bank.mock_bank import MockBank
from data.generate import generate
from guardian.features import RAW, normalize_payment

API = "v5.1.0"


class OBPError(RuntimeError):
    pass


class OBPBank(MockBank):
    def __init__(self, base_url: str, username: str, password: str, consumer_key: str, bank_id: str,
                 account_id: str, merchant_account_id: str, user_id: str = "u0", view_id: str = "owner",
                 session: requests.Session | None = None, n_users: int = 20, seed: int = 1):
        super().__init__(generate(n_users=n_users, seed=seed))
        self.base = base_url.rstrip("/")
        self.bank_id, self.account_id, self.view_id = bank_id, account_id, view_id
        self.merchant_account_id, self.user_id = merchant_account_id, user_id
        self.http = session or requests.Session()
        token = self._call("POST", "/obp/v6.0.0/my/logins/direct", headers={
            "DirectLogin": f"username={username}, password={password}, consumer_key={consumer_key}"})["token"]
        self.http.headers.update({"DirectLogin": f"token={token}", "Content-Type": "application/json"})

    @classmethod
    def from_env(cls) -> "OBPBank":
        e = os.environ
        return cls(e.get("OBP_BASE_URL", "https://apisandbox.openbankproject.com"), e["OBP_USERNAME"],
                   e["OBP_PASSWORD"], e["OBP_CONSUMER_KEY"], e["OBP_BANK_ID"], e["OBP_ACCOUNT_ID"],
                   e["OBP_MERCHANT_ACCOUNT_ID"])

    def _call(self, method: str, path: str, **kwargs) -> dict:
        r = self.http.request(method, self.base + path, timeout=20, **kwargs)
        if r.status_code >= 400:
            raise OBPError(f"OBP {method} {path} -> {r.status_code}: {r.text[:300]}")
        return r.json()

    def _account(self, suffix: str) -> str:
        return f"/obp/{API}/banks/{self.bank_id}/accounts/{self.account_id}/{self.view_id}{suffix}"

    def get_balance(self, user_id: str) -> float:
        if user_id != self.user_id:  # other demo users stay local
            return super().get_balance(user_id)
        return float(self._call("GET", self._account("/account"))["balance"]["amount"])

    def obp_transactions(self) -> list[dict]:
        """Raw transactions of the real OBP account (for the UI / debugging)."""
        return self._call("GET", self._account("/transactions"))["transactions"]

    def make_payment(self, payment: dict) -> dict:
        p = normalize_payment(payment)
        if p["user_id"] != self.user_id:
            return super().make_payment(p)
        # Sandbox merchants are all one OBP account; who/what was bought travels in the description.
        meta = {"payee": p["payee"], "category": p["merchant_category"], "country": p["country"],
                "agent": p["is_agent"]}
        request = self._call("POST", self._account("/transaction-request-types/SANDBOX_TAN/transaction-requests"),
                             data=json.dumps({"to": {"bank_id": self.bank_id, "account_id": self.merchant_account_id},
                                              "value": {"currency": "EUR", "amount": f"{p['amount']:.2f}"},
                                              "description": json.dumps(meta)}))
        tx = {k: p[k] for k in RAW}
        self.tx = pd.concat([self.tx, pd.DataFrame([tx])], ignore_index=True)
        return {**tx, "obp_request_id": request.get("id"), "obp_status": request.get("status")}


def get_bank() -> MockBank:
    """USE_STRIPE=1 -> Stripe test mode (needs STRIPE_SECRET_KEY=sk_test_...);
    USE_MOCK_BANK=0 -> OBP sandbox (needs the OBP_* env vars); otherwise the in-memory mock (default)."""
    if os.environ.get("USE_STRIPE", "0") == "1":
        from bank.stripe_client import StripeBank
        return StripeBank.from_env()
    if os.environ.get("USE_MOCK_BANK", "1") == "0":
        return OBPBank.from_env()
    return MockBank.generated()
