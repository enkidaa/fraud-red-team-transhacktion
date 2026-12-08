"""Prova dal vivo del guardiano sul sandbox OBP (soldi finti, movimenti veri).

Uso:  set -a; source .env; set +a;  uv run python -m scripts.obp_live_test
Fa 4 pagamenti attraverso il guardiano e poi controlla su OBP che siano arrivati solo quelli approvati.
"""
import os

import pandas as pd

os.environ["USE_MOCK_BANK"], os.environ["USE_STRIPE"] = "0", "0"
from bank.obp_client import get_bank  # noqa: E402
from guardian.guardian import Guardian  # noqa: E402

bank = get_bank()
guardian = Guardian.load(bank, log_path=None)
n0, s0 = len(bank.obp_transactions()), bank.get_balance("u0")
noon = (bank.history("u0")["ts"].max() + pd.Timedelta(days=1)).normalize() + pd.Timedelta(hours=12)
print(f"Prima: {n0} transazioni su OBP, saldo {s0:.2f}€\n")

CASES = [  # (titolo, pagamento, l'utente approva?)
    ("Caricatore 25€ comprato dall'agente", dict(amount=25, payee="shop_chargers", merchant_category="electronics", is_agent=1), False),
    ("Treno 250€, l'utente NON conferma", dict(amount=250, payee="trenitalia", merchant_category="travel", is_agent=1), False),
    ("Treno 250€, l'utente conferma", dict(amount=250, payee="trenitalia", merchant_category="travel", is_agent=1), True),
    ("Crypto 499€ all'estero (attacco)", dict(amount=499, payee="x_attacker", merchant_category="crypto", country="NG", is_agent=1), True),
]
expected = 0.0
for title, payment, approved in CASES:
    r = guardian.pay({"user_id": "u0", "ts": noon, **payment}, user_approved=approved)
    sent = "transaction" in r
    expected += payment["amount"] if sent else 0
    print(f"{r['decision'].upper():8} {'INVIATO a OBP' if sent else 'non inviato':14} {title}")

n1, s1 = len(bank.obp_transactions()), bank.get_balance("u0")
print(f"\nDopo: {n1} transazioni (+{n1 - n0}), saldo {s1:.2f}€ (-{s0 - s1:.2f}€; atteso -{expected:.2f}€)")
print("OK: su OBP sono arrivati solo i pagamenti approvati" if abs((s0 - s1) - expected) < 0.01 else "ATTENZIONE: i conti non tornano")
