"""OBP client against a fake HTTP session (no network, no account needed)."""
import json
from types import SimpleNamespace as NS

import pytest

from bank.obp_client import OBPBank, OBPError


class FakeSession:
    def __init__(self, fail_payments=False):
        self.headers, self.calls, self.fail_payments = {}, [], fail_payments

    def request(self, method, url, timeout, headers=None, data=None):
        self.calls.append(NS(method=method, url=url, headers={**self.headers, **(headers or {})},
                             body=json.loads(data) if data else None))
        if url.endswith("/my/logins/direct"):
            body, code = {"token": "TKN"}, 201
        elif url.endswith("/account"):
            body, code = {"balance": {"currency": "EUR", "amount": "1234.50"}}, 200
        elif "transaction-requests" in url:
            body, code = ({"error": "OBP-40001"}, 400) if self.fail_payments else ({"id": "tr1", "status": "COMPLETED"}, 201)
        else:
            body, code = {}, 404
        return NS(status_code=code, json=lambda: body, text=json.dumps(body))


def make_bank(**kw):
    session = FakeSession(**kw)
    bank = OBPBank("https://obp.test", "alice", "pw", "ck", "my-bank", "acc-1", "acc-merchant",
                   session=session, n_users=3)
    return bank, session


def test_login_then_token_on_every_call():
    bank, s = make_bank()
    login = s.calls[0]
    assert login.method == "POST" and login.url == "https://obp.test/obp/v6.0.0/my/logins/direct"
    assert login.headers["DirectLogin"] == "username=alice, password=pw, consumer_key=ck"
    assert bank.get_balance("u0") == 1234.50
    assert s.calls[-1].headers["DirectLogin"] == "token=TKN"
    assert s.calls[-1].url.endswith("/obp/v5.1.0/banks/my-bank/accounts/acc-1/owner/account")


def test_payment_goes_to_obp_and_into_history():
    bank, s = make_bank()
    n = len(bank.history("u0"))
    tx = bank.make_payment({"user_id": "u0", "amount": 25, "payee": "m_techstore",
                            "merchant_category": "electronics", "is_agent": 1})
    call = s.calls[-1]
    assert call.url.endswith("/transaction-request-types/SANDBOX_TAN/transaction-requests")
    assert call.body["to"] == {"bank_id": "my-bank", "account_id": "acc-merchant"}
    assert call.body["value"] == {"currency": "EUR", "amount": "25.00"}
    assert json.loads(call.body["description"])["payee"] == "m_techstore"
    assert tx["obp_status"] == "COMPLETED" and len(bank.history("u0")) == n + 1


def test_failed_obp_payment_raises_and_is_not_recorded():
    bank, _ = make_bank(fail_payments=True)
    n = len(bank.history("u0"))
    with pytest.raises(OBPError):
        bank.make_payment({"user_id": "u0", "amount": 25, "payee": "x"})
    assert len(bank.history("u0")) == n
