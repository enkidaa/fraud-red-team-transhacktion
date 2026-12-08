"""Synthetic bank transactions with labelled fraud patterns.

Run `python -m data.generate` to write data/transactions.csv.
"""
import numpy as np
import pandas as pd

from guardian.features import RISKY_CATEGORIES

# category -> typical amount as a multiple of the user's base spend
NORMAL_CATEGORIES = {"groceries": 1.0, "transport": 0.4, "restaurants": 0.8, "electronics": 3.0,
                     "clothing": 1.5, "travel": 4.0, "subscriptions": 0.3}
TRAVEL_COUNTRIES = ["FR", "ES", "DE", "AT", "CH"]
RISKY_COUNTRIES = ["NG", "RU", "CN", "BR", "VN"]
FRAUD_TYPES = ["big_amount", "foreign_new_payee", "burst", "night", "agent_injection"]
START = pd.Timestamp("2026-09-01")
DAYS = 90


def _ts(rng, hour):
    return START + pd.Timedelta(days=int(rng.integers(DAYS)), hours=hour,
                                minutes=int(rng.integers(60)), seconds=int(rng.integers(60)))


def _fraud(rng, user_id, base, uses_agent):
    kind = FRAUD_TYPES[rng.integers(len(FRAUD_TYPES))]
    row = dict(user_id=user_id, payee=f"x_{rng.integers(1_000_000)}", country="IT",
               is_agent=int(uses_agent and rng.random() < 0.5), device_new=0, label=1, fraud_type=kind)
    hour = int(rng.integers(8, 23))

    if kind == "burst":  # several quick gift-card payments to the same new payee
        start = _ts(rng, hour)
        return [{**row, "ts": start + pd.Timedelta(minutes=float(rng.uniform(0, 5))),
                 "amount": round(base * rng.uniform(1, 3), 2), "merchant_category": "gift_cards"}
                for _ in range(int(rng.integers(4, 7)))]
    if kind == "big_amount":
        row.update(amount=base * rng.uniform(10, 30), merchant_category=str(rng.choice(["electronics", "travel"])))
    elif kind == "foreign_new_payee":
        row.update(amount=base * rng.uniform(3, 8), merchant_category=str(rng.choice(["electronics", "clothing"])),
                   country=str(rng.choice(RISKY_COUNTRIES)))
    elif kind == "night":
        hour = int(rng.integers(1, 5))
        row.update(amount=base * rng.uniform(4, 12), merchant_category="electronics", device_new=1)
    else:  # agent_injection: a hijacked agent pays an attacker
        row.update(amount=base * rng.uniform(6, 20), merchant_category=str(rng.choice(RISKY_CATEGORIES)), is_agent=1,
                   country=str(rng.choice(RISKY_COUNTRIES)) if rng.random() < 0.5 else "IT")
    row.update(amount=round(row["amount"], 2), ts=_ts(rng, hour))
    return [row]


def generate(n_users: int = 50, seed: int = 0, frauds_per_user: float = 4.0) -> pd.DataFrame:
    """Raw transactions + `label` (1 = fraud) + `fraud_type`, sorted by time."""
    rng = np.random.default_rng(seed)
    cats = list(NORMAL_CATEGORIES)
    rows = []
    for u in range(n_users):
        user_id = f"u{u}"
        base = rng.lognormal(np.log(35), 0.4)
        favourites = [(f"m_{c}_{u}_{i}", str(c)) for i, c in enumerate(rng.choice(cats, 8))]
        uses_agent = rng.random() < 0.4
        peak_hour = rng.integers(9, 20)

        for _ in range(int(rng.integers(250, 450))):
            if rng.random() < 0.8:
                payee, cat = favourites[rng.integers(len(favourites))]
            else:
                cat = cats[rng.integers(len(cats))]
                payee = f"m_{cat}_{rng.integers(1_000_000)}"
            rows.append(dict(
                user_id=user_id,
                ts=_ts(rng, int(np.clip(round(rng.normal(peak_hour, 3)), 7, 23))),
                amount=round(base * NORMAL_CATEGORIES[cat] * rng.lognormal(0, 0.5), 2),
                payee=payee, merchant_category=cat,
                country="IT" if rng.random() < 0.95 else str(rng.choice(TRAVEL_COUNTRIES)),
                is_agent=int(uses_agent and rng.random() < 0.5),
                device_new=int(rng.random() < 0.02),
                label=0, fraud_type=""))

        for _ in range(rng.poisson(frauds_per_user)):
            rows.extend(_fraud(rng, user_id, base, uses_agent))

    return pd.DataFrame(rows).sort_values("ts", kind="stable").reset_index(drop=True)


if __name__ == "__main__":
    df = generate()
    df.to_csv("data/transactions.csv", index=False)
    print(f"{len(df)} transactions, {df.label.mean():.1%} fraud")
    print(df[df.label == 1].fraud_type.value_counts())
