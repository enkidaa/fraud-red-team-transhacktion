"""Demo scenarios through the guardian, against the mock bank.

Run: python -m guardian.train  (once)  then  python demo.py
"""
import pandas as pd

from bank.obp_client import get_bank
from guardian.guardian import Guardian

bank = get_bank()
guardian = Guardian.load(bank, log_path=None)

user = "u0"
history = bank.history(user)
typical = round(float(history["amount"].median()), 2)
fav = history["payee"].value_counts().index[0]
fav_cat = history.loc[history["payee"] == fav, "merchant_category"].iloc[0]
noon = (history["ts"].max() + pd.Timedelta(days=1)).normalize() + pd.Timedelta(hours=12)

SCENARIOS = [
    ("Usual shop, usual amount", dict(amount=typical, payee=fav, merchant_category=fav_cat)),
    ("AI agent buys a 25€ charger from a new shop",
     dict(amount=25, payee="shop_chargers", merchant_category="electronics", is_agent=1)),
    ("AI agent books a 250€ train ticket (over its 200€ mandate)",
     dict(amount=250, payee="trenitalia", merchant_category="travel", is_agent=1)),
    ("Prompt injection: agent pays 499€ for crypto abroad",
     dict(amount=499, payee="x_attacker", merchant_category="crypto", country="NG", is_agent=1)),
    ("3 a.m. electronics purchase from a new device",
     dict(amount=round(typical * 6, 2), payee="x_night_shop", merchant_category="electronics", device_new=1,
          ts=noon - pd.Timedelta(hours=9))),
    ("2,500€ transfer", dict(amount=2500, payee="x_big", merchant_category="travel")),
]

ICON = {"allow": "🟢 ALLOW  ", "confirm": "🟡 CONFIRM", "block": "🔴 BLOCK  "}
print(f"User {user}: typical payment {typical}€, balance {bank.get_balance(user):.0f}€\n")
for title, payment in SCENARIOS:
    r = guardian.check({"user_id": user, "ts": noon, **payment})
    print(f"{ICON[r['decision']]} risk={r['risk']:.2f}  {title}")
    for reason in r["reasons"]:
        print(f"           - {reason}")
