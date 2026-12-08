"""Ricarica il conto utente sul sandbox OBP fino a un saldo obiettivo (default 3000€).

Uso:  set -a; source .env; set +a;  uv run python -m scripts.obp_topup [saldo_obiettivo]
Sposta i soldi dal conto "negozi" al conto utente con richieste SANDBOX_TAN ("Stipendio dicembre").
Le divide in rate da 900€: sopra i 1000€ il sandbox chiede l'approvazione di un secondo utente (maker/checker).
"""
import json
import sys

from bank.obp_client import API, OBPBank

target = float(sys.argv[1]) if len(sys.argv) > 1 else 3000.0
bank = OBPBank.from_env()
before = bank.get_balance(bank.user_id)
missing = round(target - before, 2)
if missing <= 0:
    sys.exit(f"Saldo già {before:.2f}€, niente da ricaricare.")
path = (f"/obp/{API}/banks/{bank.bank_id}/accounts/{bank.merchant_account_id}/owner"
        "/transaction-request-types/SANDBOX_TAN/transaction-requests")
CHUNK = 900.0
left = missing
while left > 0:
    amount = round(min(CHUNK, left), 2)
    req = bank._call("POST", path, data=json.dumps({
        "to": {"bank_id": bank.bank_id, "account_id": bank.account_id},
        "value": {"currency": "EUR", "amount": f"{amount:.2f}"}, "description": "Stipendio dicembre"}))
    print(f"  ricarica {amount:.2f}€ -> {req.get('status')}")
    left = round(left - amount, 2)
print(f"Saldo: {before:.2f}€ -> {bank.get_balance(bank.user_id):.2f}€")
