"""In-memory bank with synthetic history. Plan B if the OBP sandbox is down (USE_MOCK_BANK=1).

An OBP client should expose the same methods so the guardian doesn't care which one it gets.
"""
import pandas as pd

from data.generate import generate
from guardian.features import RAW, normalize_payment


class MockBank:
    def __init__(self, transactions: pd.DataFrame, starting_balance: float = 5000.0):
        self.tx = transactions[RAW].copy()
        self.balances = {u: starting_balance for u in self.tx["user_id"].unique()}

    @classmethod
    def generated(cls, n_users: int = 20, seed: int = 1) -> "MockBank":
        return cls(generate(n_users=n_users, seed=seed))

    def history(self, user_id: str) -> pd.DataFrame:
        return self.tx[self.tx["user_id"] == user_id]

    def get_balance(self, user_id: str) -> float:
        return self.balances[user_id]

    def spent_today(self, user_id: str, ts) -> float:
        h = self.history(user_id)
        return float(h.loc[h["ts"].dt.normalize() == pd.Timestamp(ts).normalize(), "amount"].sum())

    def make_payment(self, payment: dict) -> dict:
        p = normalize_payment(payment)
        if p["amount"] > self.balances[p["user_id"]]:
            raise ValueError("Insufficient funds")
        tx = {k: p[k] for k in RAW}
        self.tx = pd.concat([self.tx, pd.DataFrame([tx])], ignore_index=True)
        self.balances[p["user_id"]] -= p["amount"]
        return tx
