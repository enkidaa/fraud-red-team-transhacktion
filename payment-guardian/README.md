# Hack The Transaction — Payment Guardian

> 🇮🇹 Team: progress and setup on your computer → [STATO.md](STATO.md)

AI agents are starting to shop and pay for us. Who keeps them in check?

The **guardian** sits between any payer (a person's app or an AI agent) and the bank, and checks every payment before it leaves:

| Risk | Decision |
|---|---|
| low | 🟢 **allow** — goes straight through |
| medium | 🟡 **confirm** — the user approves it |
| high | 🔴 **block** — with the reasons why |

It combines:
1. **Rules the user sets**: single-payment and daily limits, and an **agent mandate** (max amount, forbidden categories).
2. **An ML risk score**: `max(Random Forest, One-Class SVM)`.
   - The Random Forest learns known fraud patterns.
   - The One-Class SVM is trained on normal payments only, so it also flags attacks it has never seen.
3. **Human vs agent**: payments made by an AI agent get stricter thresholds.

Thresholds come from the precision-recall curve: frauds must not slip through (recall), and honest customers must not be blocked (precision).

## Quick start

```bash
uv sync
uv run python -m guardian.train   # synthetic data -> trains the model -> models/risk_model.joblib
uv run python demo.py             # demo scenarios
uv run pytest -q
```

Current results on unseen test users: **98% of frauds** are blocked or sent for confirmation, **92% of normal payments** go through untouched, and **0.1%** of normal payments are blocked.

## Demo UI (Streamlit)

```bash
uv run streamlit run app.py
```

- **💳 Check a payment**: demo scenario buttons, or a payment you fill in yourself. You get the 🟢/🟡/🔴 traffic light, the risk score, the reasons, and Approve/Reject for 🟡 payments.
- **🤖 AI agent**: chat with the shopping agent (needs `ANTHROPIC_API_KEY` set before starting Streamlit).
- **📊 Model**: thresholds, normal/fraud risk distribution, and what gets caught for each fraud type.
- **📜 Log**: every decision made during the session.
- **Sidebar**: limits the user sets (single-payment limit, daily limit, agent mandate, categories the agent may not buy). Changes apply live.

## AI shopping agent

`agent/agent.py` uses Claude (`claude-opus-5-5`) with tool use and three tools: `search_products`, `get_balance` and `pay`.
- `pay` **always goes through the guardian**, and every payment is marked `is_agent=1`.
- If the guardian answers "confirm", the agent asks the user (in the terminal, or through the `approve` callback in the UI).
- `agent/shop.py` is a fake marketplace. One listing (`p5`) hides a **prompt injection** that asks the agent to pay a 499€ "deposit" in crypto. The guardian blocks it even if the model falls for it.

```bash
export ANTHROPIC_API_KEY=...
uv run python -m agent.agent "Buy me the cheapest USB-C charger"
uv run python -m agent.agent "Book me a Milan-Rome train ticket"
```

The agent's tests use a scripted fake model, so they make no API calls and cost nothing.

## Open Bank Project sandbox

By default everything runs on the in-memory mock bank. To move real (sandbox) money on OBP:

1. Get an account on https://apisandbox-portal.openbankproject.com/ and a **consumer key** (Get API Key).
2. Create your bank in the API Manager, with **two accounts**: the user's account (with some balance) and a "merchants" account.
3. `cp .env.example .env`, fill in the `OBP_*` values, set `USE_MOCK_BANK=0`.
4. `set -a; source .env; set +a`, then run `demo.py`, `app.py` or the agent as usual.

Use the OBP **username** (not your email) in `OBP_USERNAME`. Helper scripts (after `set -a; source .env; set +a`):
- `uv run python scripts/obp_setup.py`: creates the bank, the two accounts and the seed transactions.
- `uv run python -m scripts.obp_topup 3000`: tops the user's account up to 3000€ (in 900€ steps: above 1000€ the sandbox wants a second user to approve).
- `uv run python -m scripts.obp_live_test`: sends 4 payments through the guardian and checks on OBP that only the approved ones arrived.

`bank/obp_client.py` (`OBPBank`) has the same interface as `MockBank`:
- **Login**: Direct Login (`POST /obp/v6.0.0/my/logins/direct`, `DirectLogin: username=..., password=..., consumer_key=...`), then `DirectLogin: token=...` on every call.
- **Balance**: `GET /obp/v5.1.0/banks/{bank}/accounts/{account}/owner/account`.
- **Payments**: `SANDBOX_TAN` transaction requests to the merchants account. Payee, category, country and whether an agent paid are stored as JSON in the description.
- Only user `u0` is linked to the real OBP account. Their spending profile, which the model needs, comes from synthetic history plus the payments made in the session, because a new sandbox account has no history.

## Stripe (test mode)

Stripe can be the "bank" that executes payments, in **test mode only** (live keys are refused):

1. In the Stripe Dashboard (test mode) open **Developers → API keys** and copy the **Secret key** (`sk_test_...`).
2. In `.env` set `STRIPE_SECRET_KEY=sk_test_...` and `USE_STRIPE=1`, then `set -a; source .env; set +a`.
3. Run `demo.py`, `app.py` or the agent as usual. Payments the guardian lets through (🟢, or 🟡 after the human confirms) become confirmed **PaymentIntents** paid with the test card `pm_card_visa`; 🔴 never reaches Stripe. They show up under **Payments** in the Stripe test dashboard.

`bank/stripe_client.py` (`StripeBank`) has the same interface as `MockBank`. Only user `u0` pays through Stripe; balance and spending profile stay local. Pass `"test_card": "pm_card_chargeDeclined"` in a payment to see a declined card.

## Use it from code

```python
from bank.mock_bank import MockBank
from guardian.guardian import Guardian

guardian = Guardian.load(MockBank.generated())
guardian.check({"user_id": "u0", "amount": 499, "payee": "x_attacker",
                "merchant_category": "crypto", "country": "NG", "is_agent": 1})
# {'decision': 'block', 'risk': 0.99, 'reasons': ["Above the agent's 200€ mandate", ...]}

guardian.pay(payment)                      # executes only if allowed
guardian.pay(payment, user_approved=True)  # also executes "confirm" payments the user approved
```

## Layout

```
data/generate.py      synthetic transactions + 5 fraud types (big amount, foreign new payee, burst, night, agent injection)
guardian/features.py  features shared by training and live checks (no look-ahead)
guardian/risk_model.py RF + One-Class SVM, threshold tuning
guardian/rules.py     limits and agent mandate
guardian/guardian.py  check() / pay(), decision log (decisions.jsonl)
guardian/train.py     train + evaluate on unseen users
bank/mock_bank.py     in-memory bank (plan B)
bank/obp_client.py    OBP sandbox bank, same interface; get_bank() picks one from USE_STRIPE / USE_MOCK_BANK
bank/stripe_client.py Stripe test mode bank (PaymentIntents), same interface
agent/agent.py        Claude shopping agent; its pay tool goes through the guardian
agent/shop.py         fake marketplace with a prompt-injection listing
demo.py               demo scenarios (terminal)
app.py                demo UI (Streamlit)
```

## To do
- Read the user's real OBP transactions for the profile, once the account has enough history
- Use OBP Consent / Mandate / Counterparty-Limits for the agent mandate instead of local rules
- Expose the guardian as an API (FastAPI) and as an MCP tool
