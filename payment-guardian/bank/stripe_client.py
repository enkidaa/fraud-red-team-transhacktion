"""Stripe in TEST MODE as a second "bank", behind the same interface as MockBank.

The guardian decides, Stripe executes: Guardian.pay() only calls make_payment() when the decision is
"allow", or "confirm" plus the user's approval. A "block" never reaches Stripe.

Each payment of the linked user becomes a confirmed PaymentIntent paid with a Stripe test card
(pm_card_visa by default; pass "test_card": "pm_card_chargeDeclined" etc. to try failures).
Balance and spending profile stay local (synthetic history + this session's payments), like OBPBank.

Safety: only test keys (sk_test_ / rk_test_) are accepted, so no real money can ever move.
"""
import os
import uuid

import pandas as pd
import requests

from bank.mock_bank import MockBank
from data.generate import generate
from guardian.features import RAW, normalize_payment

API = "https://api.stripe.com/v1"
TEST_KEY_PREFIXES = ("sk_test_", "rk_test_")


class StripeError(RuntimeError):
    pass


class StripeBank(MockBank):
    def __init__(self, secret_key: str, user_id: str = "u0", currency: str = "eur",
                 default_card: str = "pm_card_visa", session: requests.Session | None = None,
                 n_users: int = 20, seed: int = 1):
        if not secret_key or not secret_key.startswith(TEST_KEY_PREFIXES):
            raise StripeError("STRIPE_SECRET_KEY must be a Stripe TEST key (sk_test_...): live keys are refused")
        super().__init__(generate(n_users=n_users, seed=seed))
        self.user_id, self.currency, self.default_card = user_id, currency, default_card
        self.http = session or requests.Session()
        self.http.headers.update({"Authorization": f"Bearer {secret_key}"})

    @classmethod
    def from_env(cls) -> "StripeBank":
        return cls(os.environ.get("STRIPE_SECRET_KEY", ""))

    def _call(self, method: str, path: str, **kwargs) -> dict:
        r = self.http.request(method, API + path, timeout=20, **kwargs)
        body = r.json()
        if r.status_code >= 400:
            err = body.get("error", {})
            raise StripeError(f"Stripe {method} {path} -> {r.status_code}: "
                              f"{err.get('code') or err.get('type')}: {err.get('message', '')[:200]}")
        return body

    def make_payment(self, payment: dict) -> dict:
        p = normalize_payment(payment)
        if p["user_id"] != self.user_id:  # other demo users stay local
            return super().make_payment(p)
        if p["amount"] > self.balances[p["user_id"]]:
            raise ValueError("Insufficient funds")
        intent = self._call("POST", "/payment_intents", headers={"Idempotency-Key": str(uuid.uuid4())}, data={
            "amount": int(round(p["amount"] * 100)),  # Stripe wants the smallest unit (cents)
            "currency": self.currency,
            "payment_method": payment.get("test_card", self.default_card),
            "payment_method_types[]": "card",
            "confirm": "true",
            "description": f"Payment Guardian: {p['payee']} ({p['merchant_category']})",
            "metadata[payee]": p["payee"],
            "metadata[category]": p["merchant_category"],
            "metadata[country]": p["country"],
            "metadata[agent]": str(p["is_agent"]),
        })
        if intent.get("status") != "succeeded":
            raise StripeError(f"PaymentIntent {intent.get('id')} not paid: status={intent.get('status')}")
        tx = {k: p[k] for k in RAW}
        self.tx = pd.concat([self.tx, pd.DataFrame([tx])], ignore_index=True)
        self.balances[p["user_id"]] -= p["amount"]
        return {**tx, "stripe_payment_intent": intent["id"], "stripe_status": intent["status"]}
