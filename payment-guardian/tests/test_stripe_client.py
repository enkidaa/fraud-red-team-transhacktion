"""Stripe test-mode bank against a fake HTTP session (no network, no key needed)."""
import json
from types import SimpleNamespace as NS

import pytest

from bank.stripe_client import StripeBank, StripeError
from guardian.guardian import Guardian
from guardian.rules import Policy

PAY = {"user_id": "u0", "amount": 25.5, "payee": "m_techstore", "merchant_category": "electronics", "is_agent": 1}


class FakeSession:
    def __init__(self, declined=False):
        self.headers, self.calls, self.declined = {}, [], declined

    def request(self, method, url, timeout, headers=None, data=None):
        self.calls.append(NS(method=method, url=url, headers={**self.headers, **(headers or {})}, data=data))
        if self.declined:
            body, code = {"error": {"type": "card_error", "code": "card_declined", "message": "Your card was declined."}}, 402
        else:
            body, code = {"id": "pi_123", "status": "succeeded", "amount": data["amount"]}, 200
        return NS(status_code=code, json=lambda: body, text=json.dumps(body))


def make_bank(**kw):
    s = FakeSession(**kw)
    return StripeBank("sk_test_fake", session=s, n_users=3), s


def test_live_or_missing_keys_are_refused():
    for key in ("", "sk_live_abc", "pk_test_abc"):
        with pytest.raises(StripeError):
            StripeBank(key, session=FakeSession(), n_users=3)


def test_payment_creates_confirmed_payment_intent():
    bank, s = make_bank()
    n, balance = len(bank.history("u0")), bank.get_balance("u0")
    tx = bank.make_payment(PAY)
    call = s.calls[-1]
    assert call.method == "POST" and call.url == "https://api.stripe.com/v1/payment_intents"
    assert call.headers["Authorization"] == "Bearer sk_test_fake" and call.headers["Idempotency-Key"]
    assert call.data["amount"] == 2550 and call.data["currency"] == "eur"
    assert call.data["payment_method"] == "pm_card_visa" and call.data["confirm"] == "true"
    assert call.data["metadata[payee]"] == "m_techstore" and call.data["metadata[agent]"] == "1"
    assert tx["stripe_payment_intent"] == "pi_123" and tx["stripe_status"] == "succeeded"
    assert len(bank.history("u0")) == n + 1 and bank.get_balance("u0") == balance - 25.5


def test_declined_card_raises_and_is_not_recorded():
    bank, _ = make_bank(declined=True)
    n = len(bank.history("u0"))
    with pytest.raises(StripeError, match="card_declined"):
        bank.make_payment(PAY)
    assert len(bank.history("u0")) == n


class FixedModel:
    """Stub risk model that always returns the same decision, to test the guardian -> Stripe gate."""
    def __init__(self, decision):
        self.decision = decision

    def score(self, row):
        return [0.5]

    def decide(self, risk, strictness):
        return self.decision


@pytest.mark.parametrize("decision, approved, charged", [
    ("allow", False, True),     # 🟢 passa
    ("confirm", False, False),  # 🟡 senza conferma umana: niente
    ("confirm", True, True),    # 🟡 confermato
    ("block", True, False),     # 🔴 mai, anche se "approvato"
])
def test_guardian_only_lets_approved_payments_reach_stripe(decision, approved, charged):
    bank, s = make_bank()
    guardian = Guardian(FixedModel(decision), bank, policy=Policy(agent_max_per_payment=10_000), log_path=None)
    result = guardian.pay({**PAY, "amount": 5}, user_approved=approved)
    assert result["decision"] == decision
    assert ("transaction" in result) == charged
    assert len(s.calls) == (1 if charged else 0)
