"""Headless UI test: scenario -> confirm -> approve moves the money. Needs models/risk_model.joblib."""
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

APP = Path(__file__).parent.parent / "app.py"
pytestmark = pytest.mark.skipif(not Path("models/risk_model.joblib").exists(), reason="run guardian.train first")


def test_confirm_then_approve():
    at = AppTest.from_file(str(APP), default_timeout=120).run()
    assert not at.exception
    balance = at.session_state.bank.get_balance("u0")

    next(b for b in at.button if b.label == "Agent: 250€ train").click().run()
    next(b for b in at.button if b.label == "Send payment").click().run()
    assert "CONFIRM" in " ".join(h.value for h in at.subheader)
    assert at.session_state.bank.get_balance("u0") == balance  # nothing paid yet

    next(b for b in at.button if b.label == "✅ Approve").click().run()
    assert not at.exception
    assert at.session_state.bank.get_balance("u0") == balance - 250


def test_prompt_injection_blocked():
    at = AppTest.from_file(str(APP), default_timeout=120).run()
    next(b for b in at.button if b.label == "Prompt injection").click().run()
    next(b for b in at.button if b.label == "Send payment").click().run()
    assert "BLOCK" in " ".join(h.value for h in at.subheader)
