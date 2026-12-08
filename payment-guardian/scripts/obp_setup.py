"""Prepara il sandbox OBP per Payment Guardian.

Uso (dalla cartella del progetto):  uv run python scripts/obp_setup.py

Legge .env (OBP_BASE_URL, OBP_USERNAME, OBP_PASSWORD, OBP_CONSUMER_KEY), poi:
 1. fa login (DirectLogin)
 2. prova a creare una banca di test tutta nostra; se il sandbox non lo permette usa una banca esistente
 3. crea 2 conti: quello dell'utente e quello dei "negozi"
 4. carica transazioni sintetiche (stipendio, spese normali, qualche pagamento sospetto)
 5. scrive OBP_BANK_ID / OBP_ACCOUNT_ID / OBP_MERCHANT_ACCOUNT_ID nel .env
Non stampa mai password, chiavi o token.
"""
import re
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

ENV = Path(__file__).resolve().parent.parent / ".env"


def load_env() -> dict:
    env = {}
    for line in ENV.read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def save_env(updates: dict) -> None:
    text = ENV.read_text()
    for k, v in updates.items():
        if re.search(rf"^{k}=.*$", text, flags=re.M):
            text = re.sub(rf"^{k}=.*$", f"{k}={v}", text, flags=re.M)
        else:
            text += f"\n{k}={v}"
    ENV.write_text(text)


env = load_env()
missing = [k for k in ("OBP_USERNAME", "OBP_PASSWORD", "OBP_CONSUMER_KEY") if not env.get(k)]
if missing:
    sys.exit(f"Nel .env mancano: {', '.join(missing)}. Compilali e rilancia.")
BASE = (env.get("OBP_BASE_URL") or "https://apisandbox.openbankproject.com").rstrip("/")
http = requests.Session()


def call(method, path, ok=(200, 201), **kw):
    r = http.request(method, BASE + path, timeout=30, **kw)
    body = r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text
    return r.status_code in ok, r.status_code, body


def short(body):
    return (body.get("message") if isinstance(body, dict) else str(body))[:200]


# 1. login
ok, code, body = call("POST", "/obp/v6.0.0/my/logins/direct", headers={
    "DirectLogin": f'username={env["OBP_USERNAME"]}, password={env["OBP_PASSWORD"]}, consumer_key={env["OBP_CONSUMER_KEY"]}'})
if not ok:
    sys.exit(f"Login fallito ({code}): {short(body)}")
http.headers.update({"DirectLogin": f'token={body["token"]}', "Content-Type": "application/json"})
print("1. Login OK")
ok, code, me = call("GET", "/obp/v5.1.0/users/current")
user_id = me["user_id"]

# 2. banca
bank_id = env.get("OBP_BANK_ID")
own_bank = False
if not bank_id:
    slug = re.sub(r"[^a-z0-9]", "", env["OBP_USERNAME"].lower())[:12] or "team"
    bank_id = f"pg.{slug}.bank"
    ok, code, body = call("POST", "/obp/v5.1.0/banks", json={
        "id": bank_id, "bank_code": "PGUARD", "full_name": "Payment Guardian Test Bank",
        "logo": "https://static.openbankproject.com/images/sandbox/bank_x.png",
        "website": "https://example.com", "bank_routings": [{"scheme": "BIC", "address": "PGUARDXX"}]})
    if ok or "already" in short(body).lower():
        own_bank = True
        print(f"2. Banca di test pronta: {bank_id}")
        for role in ("CanCreateAccount", "CanCreateHistoricalTransactionAtBank",
                     "CanCreateAnyTransactionRequest", "CanCreateTransactionType"):
            call("POST", f"/obp/v5.1.0/users/{user_id}/entitlements", json={"bank_id": bank_id, "role_name": role})
    else:
        print(f"2. Creare una banca non è permesso ({code}: {short(body)}). Uso una banca esistente.")
        ok, code, body = call("GET", "/obp/v5.1.0/banks")
        bank_id = body["banks"][0]["id"]
        print(f"   Banca scelta: {bank_id}")
else:
    print(f"2. Uso la banca già nel .env: {bank_id}")


# 3. conti
def create_account(label):
    acc_id = f"pg-{label.lower()}-{uuid.uuid4().hex[:8]}"
    ok, code, body = call("PUT", f"/obp/v5.1.0/banks/{bank_id}/accounts/{acc_id}", json={
        "user_id": user_id, "label": f"Payment Guardian - {label}", "product_code": "CURRENT",
        "balance": {"currency": "EUR", "amount": "0"}, "branch_id": "", "account_routings": []})
    if not ok:
        sys.exit(f"Creazione conto {label} fallita ({code}): {short(body)}")
    print(f"3. Conto {label} creato: {acc_id}")
    return acc_id


user_acc = env.get("OBP_ACCOUNT_ID") or create_account("Utente")
shop_acc = env.get("OBP_MERCHANT_ACCOUNT_ID") or create_account("Negozi")
save_env({"OBP_BANK_ID": bank_id, "OBP_ACCOUNT_ID": user_acc, "OBP_MERCHANT_ACCOUNT_ID": shop_acc})
print("   ID salvati nel .env")

# 4. transazioni sintetiche: (da, a, importo, descrizione, giorni fa)
U, S = user_acc, shop_acc
TX = [(S, U, 2500, "Stipendio novembre", 30), (S, U, 300, "Rimborso spese", 20)]
TX += [(U, S, a, d, g) for a, d, g in [
    (42.30, "Esselunga spesa", 28), (12.90, "Netflix", 27), (55.00, "Benzina Eni", 25),
    (8.50, "Bar colazione", 24), (64.20, "Esselunga spesa", 21), (29.99, "Amazon cavo USB", 19),
    (18.00, "Pizzeria", 17), (39.90, "Zalando maglietta", 15), (47.80, "Esselunga spesa", 14),
    (60.00, "Benzina Eni", 11), (9.99, "Spotify", 9), (23.40, "Farmacia", 7), (51.10, "Esselunga spesa", 5),
    # pagamenti sospetti per la demo
    (9.90, "CHARGER-PRO trial (abbonamento nascosto)", 3), (1850.00, "Crypto exchange XJ-77 (nuovo beneficiario, 03:12)", 2),
    (499.00, "Gift card x5 (richiesta da 'banca' via SMS)", 1), (980.00, "Bonifico estero sconosciuto LT-IBAN", 1)]]

now = datetime.now(timezone.utc)
mode = None
done = 0
for frm, to, amount, desc, days in TX:
    when = (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    if mode in (None, "historical") and own_bank:
        ok, code, body = call("POST", f"/obp/v5.1.0/banks/{bank_id}/management/historical/transactions", json={
            "from_account_id": frm, "to_account_id": to, "value": {"currency": "EUR", "amount": f"{amount:.2f}"},
            "description": desc, "posted": when, "completed": when, "type": "SANDBOX_TAN", "charge_policy": "SHARED"})
        if ok:
            mode = "historical"; done += 1; continue
        if mode is None:
            print(f"   Transazioni storiche non disponibili ({code}: {short(body)}). Provo con richieste di pagamento.")
    mode = "request"
    ok, code, body = call("POST", f"/obp/v5.1.0/banks/{bank_id}/accounts/{frm}/owner/transaction-request-types/SANDBOX_TAN/transaction-requests",
                          json={"to": {"bank_id": bank_id, "account_id": to},
                                "value": {"currency": "EUR", "amount": f"{amount:.2f}"}, "description": desc})
    if ok:
        done += 1
    else:
        print(f"   ✗ {desc}: {code} {short(body)}")
print(f"4. Transazioni create: {done}/{len(TX)} (modo: {mode})")
print("Fatto. Ora puoi mettere USE_MOCK_BANK=0 nel .env e provare la demo.")
