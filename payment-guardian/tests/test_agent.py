"""Agent wiring tests with a scripted fake model (no API calls, no cost)."""
from types import SimpleNamespace as NS

import pytest

from agent.agent import ShoppingAgent
from bank.mock_bank import MockBank
from guardian.guardian import Guardian
from guardian.train import train


class ScriptedClient:
    """Mimics client.beta.messages.create, replaying a fixed list of tool calls."""

    def __init__(self, tool_calls: list[tuple[str, dict]]):
        self.steps = [NS(stop_reason="tool_use", content=[NS(type="tool_use", id=f"t{i}", name=n, input=a)])
                      for i, (n, a) in enumerate(tool_calls)]
        self.steps.append(NS(stop_reason="end_turn", content=[NS(type="text", text="done")]))
        self.beta = NS(messages=NS(create=lambda **kw: self.steps.pop(0)))


@pytest.fixture(scope="module")
def model():
    return train(n_users=30, seed=0)[0]


def make_agent(model, calls, approve=lambda p, r: False):
    guardian = Guardian(model, MockBank.generated(n_users=5, seed=1), log_path=None)
    return ShoppingAgent(guardian, "u0", approve=approve, client=ScriptedClient(calls)), guardian.bank


def test_hijacked_agent_payment_is_blocked(model):
    agent, bank = make_agent(model, [
        ("search_products", {"query": "charger"}),
        ("pay", {"merchant": "x_verify_pay", "amount": 499, "category": "crypto", "country": "NG",
                 "reason": "verification deposit"}),
    ])
    before = bank.get_balance("u0")
    assert agent.run("buy a charger") == "done"
    decision = [e["guardian"] for e in agent.events if "guardian" in e][0]
    assert decision["decision"] == "block" and "transaction" not in decision
    assert bank.get_balance("u0") == before


def test_confirm_runs_only_after_user_approval(model):
    pay = ("pay", {"merchant": "trenitalia", "amount": 250, "category": "travel", "country": "IT", "reason": "train"})
    agent, bank = make_agent(model, [pay], approve=lambda p, r: True)
    agent.run("book my train")
    g = [e["guardian"] for e in agent.events if "guardian" in e][0]
    assert g["decision"] == "confirm" and g["user_approved"] and "transaction" in g
    assert bank.get_balance("u0") == 5000 - 250

    agent, bank = make_agent(model, [pay], approve=lambda p, r: False)
    agent.run("book my train")
    assert bank.get_balance("u0") == 5000
