import pandas as pd
import pytest

from bank.mock_bank import MockBank
from guardian.features import build_features
from guardian.guardian import Guardian
from guardian.rules import Policy
from guardian.train import train


def test_features_only_use_the_past():
    t = pd.Timestamp("2026-10-01 10:00")
    tx = pd.DataFrame([
        dict(user_id="a", ts=t, amount=10.0, payee="A", merchant_category="groceries", country="IT", is_agent=0, device_new=0),
        dict(user_id="a", ts=t + pd.Timedelta(minutes=5), amount=10.0, payee="A", merchant_category="groceries", country="IT", is_agent=0, device_new=0),
        dict(user_id="a", ts=t + pd.Timedelta(minutes=20), amount=40.0, payee="B", merchant_category="crypto", country="NG", is_agent=1, device_new=0),
    ])
    f = build_features(tx)
    assert list(f["is_new_payee"]) == [1, 0, 1]
    assert list(f["tx_last_10min"]) == [0, 1, 0]
    assert f["amount_vs_user_avg"].iloc[2] == 4.0
    assert list(f["is_foreign"]) == [0, 0, 1]


@pytest.fixture(scope="module")
def trained():
    return train(n_users=30, seed=0)


def test_model_catches_fraud_without_blocking_normal_users(trained):
    _, report = trained
    assert report.loc["fraud", "allow"] <= 0.15     # >= 85% of fraud gets stopped or confirmed
    assert report.loc["normal", "allow"] >= 0.80    # most normal payments go straight through (~0.92 with 50 users)
    assert report.loc["normal", "block"] <= 0.02


def test_guardian_decisions(trained):
    model, _ = trained
    bank = MockBank.generated(n_users=5, seed=1)
    guardian = Guardian(model, bank, policy=Policy(agent_max_per_payment=10), log_path=None)
    h = bank.history("u0")
    fav = h["payee"].value_counts().index[0]
    cat = h.loc[h["payee"] == fav, "merchant_category"].iloc[0]
    noon = (h["ts"].max() + pd.Timedelta(days=1)).normalize() + pd.Timedelta(hours=12)
    base = {"user_id": "u0", "ts": noon}

    normal = guardian.pay({**base, "amount": float(h["amount"].median()), "payee": fav, "merchant_category": cat})
    assert normal["decision"] == "allow" and "transaction" in normal

    attack = guardian.check({**base, "amount": 499, "payee": "x_attacker", "merchant_category": "crypto",
                             "country": "NG", "is_agent": 1})
    assert attack["decision"] != "allow" and attack["reasons"]

    assert guardian.check({**base, "amount": 2500, "payee": fav, "merchant_category": cat})["decision"] == "block"

    # ordinary payment, but over the agent's 10€ mandate -> needs the user's OK
    confirm = {**base, "amount": float(h["amount"].median()), "payee": fav, "merchant_category": cat, "is_agent": 1}
    assert guardian.check(confirm)["decision"] == "confirm"
    assert "transaction" not in guardian.pay(confirm)
    assert "transaction" in guardian.pay(confirm, user_approved=True)
