# A che punto siamo + setup per la squadra

*Aggiornato: martedì 1 dicembre 2026, sera. Hackathon: sabato 5/12, consegna su GitHub pubblico entro le 16:00.*

## In breve

Stiamo costruendo un **guardiano dei pagamenti per agenti AI**. Sta tra chi paga (una persona o un agente AI) e la banca, e controlla ogni pagamento prima che parta:

- 🟢 **passa** se è normale
- 🟡 **chiede conferma** all'utente se è un po' strano o supera i limiti dati all'agente
- 🔴 **blocca** se è sospetto, e spiega perché

Il guardiano usa tre cose: **regole decise dall'utente** (limiti di spesa, delega all'agente), un **modello di machine learning** (Random Forest + One-Class SVM) e soglie più severe se paga un agente.

## ✅ Fatto (tutto testato: 10 test verdi)

| Pezzo | File | Stato |
|---|---|---|
| Dati sintetici: ~17.000 pagamenti, 5 tipi di frode | `data/generate.py` | ✅ |
| Modello di rischio (RF + One-Class SVM, 2 soglie) | `guardian/risk_model.py`, `guardian/train.py` | ✅ 98% delle frodi fermate o messe in conferma, 92% dei pagamenti normali passa senza intoppi |
| Regole (limiti, delega dell'agente) | `guardian/rules.py` | ✅ |
| Guardiano `check()` / `pay()` | `guardian/guardian.py` | ✅ |
| Banca finta (piano B) | `bank/mock_bank.py` | ✅ |
| Client per la banca sandbox OBP | `bank/obp_client.py` | ✅ codice pronto, ⏳ manca un account OBP vero per provarlo |
| Agente AI che fa acquisti (Claude) | `agent/agent.py`, `agent/shop.py` | ✅ codice pronto, ⏳ manca una chiave API Anthropic per provarlo dal vivo |
| Demo da terminale | `demo.py` | ✅ |
| Interfaccia web (Streamlit) | `app.py` | ✅ |

## ⏳ Da fare

**Account e chiavi (ognuno di noi):**
- [ ] Account OBP su https://apisandbox-portal.openbankproject.com/ + consumer key ("Get API Key")
- [ ] Chiave API Anthropic su https://console.anthropic.com/ (con qualche euro di credito)
- [ ] Gruppo WhatsApp dei partecipanti
- [ ] Francesco: posto confermato anche su Stripe Community (tinyurl.com/hack-the-transaction)

**Squadra:**
- [ ] Creare nell'API Manager di OBP la nostra banca con 2 conti (utente + "negozi") e provare `USE_MOCK_BANK=0`
- [ ] Provare l'agente con Claude vero (vedi se cade nella trappola del caricatore da 9,90 €)
- [ ] Creare il repository GitHub pubblico
- [ ] Chiedere nel gruppo WhatsApp: si può portare codice già scritto? Quante persone per squadra? Come giudicano?
- [ ] Preparare le 5 slide e provare la presentazione da 3 minuti
- [ ] Registrare un video della demo come riserva

**Idee per migliorare (se c'è tempo):**
- Usare le API OBP Consent / Mandate / Counterparty-Limits per la delega dell'agente
- Esporre il guardiano come API (FastAPI) e come strumento MCP
- Spiegazioni calcolate dal modello (SHAP) invece che scritte a mano

---

## 🛠️ Setup sul tuo computer (Francesco, parti da qui)

### 1. Installa gli strumenti (una volta sola)

Serve **uv**, che gestisce Python e le librerie. Su Mac, nel Terminale:

```bash
brew install uv
```

Se non hai Homebrew, usa questo:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

Servono anche **git** e un **account GitHub**.

### 2. Prendi il codice

Quando il repository GitHub sarà pronto, scarica il codice con `git clone` seguito dall'indirizzo del repository, poi entra nella cartella con `cd hack-the-transaction`. Nel frattempo Enkida può mandarti la cartella zippata, senza la cartella `.venv.nosync`.

### 3. Installa le librerie e addestra il modello

Dentro la cartella del progetto:

```bash
uv sync
```

```bash
uv run python -m guardian.train
```

Il primo comando installa tutto. Il secondo genera i dati, addestra il modello e lo salva in `models/` (circa 1 minuto). Alla fine stampa le soglie e una tabellina con le percentuali.

### 4. Controlla che tutto funzioni

```bash
uv run pytest -q
```

Deve dire **10 passed**.

```bash
uv run python demo.py
```

Devi vedere 6 pagamenti con 🟢 🟡 🔴 e i motivi.

```bash
uv run streamlit run app.py
```

Si apre l'app nel browser. Se chiede un'email, premi Invio. Prova lo scenario "Agent: 250€ train" → Send payment → Approve.

### 5. Le tue chiavi

Copia il file di esempio:

```bash
cp .env.example .env
```

Poi **apri `.env` con un editor** e scrivi le tue chiavi vere: Anthropic e, quando li avremo, i dati OBP. Per caricarle nel terminale:

```bash
set -a; source .env; set +a
```

⚠️ **`.env` non va mai su GitHub**: è già escluso da `.gitignore`. Non mandarvi le chiavi in chat.

### 6. Prova l'agente (serve la chiave Anthropic)

```bash
uv run python -m agent.agent "Buy me the cheapest USB-C charger"
```

---

## ⚠️ Problemi già incontrati (risparmiatevi il tempo)

- **"Invalid bearer token" / "Invalid API key"**: la chiave è sbagliata o è ancora il segnaposto. Va scritta **a mano** nel terminale o in `.env`, mai con il pulsante "Run" di un esempio che contiene `sk-ant-...`.
- **Terminale dentro l'app Claude**: lì è impostata `ANTHROPIC_BASE_URL` e l'agente non riesce a raggiungere Anthropic. Prima lancia `unset ANTHROPIC_BASE_URL`. In un terminale normale non serve.
- **"No module named agent" / "Failed to spawn: streamlit"**: stai lanciando il comando da un'altra cartella. Prima fai `cd` nella cartella del progetto.
- **Cartella su iCloud** (solo Enkida): le librerie stanno in `.venv.nosync`, così iCloud non le sincronizza, e `.venv` punta lì. Su un computer normale `uv sync` crea `.venv` da solo.

## 📁 Dove trovare il resto

- `README.md`: com'è fatto il progetto e come si usa (in inglese, è quello che vedrà la giuria)
- `../PIANO_HACKATHON.md`: piano completo giorno per giorno fino a sabato (nella cartella di Enkida)
- `../HACKATHON_PROMPT.md`: contesto completo da incollare in una nuova chat con Claude (nella cartella di Enkida)

## 👥 Divisione dei ruoli (proposta)

- **Enkida**: modello di rischio, dati, soglie, grafici, parte machine learning della presentazione
- **Francesco**: agente AI, collegamento con OBP (account, banca, conti), MCP
- **Insieme**: interfaccia, demo, presentazione, repository GitHub
