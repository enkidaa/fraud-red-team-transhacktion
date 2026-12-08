# Fraud Red Team — proposta di architettura

Stato: **bozza in attesa di conferma**. Nessun codice è stato scritto.

## 1. Come ho capito il progetto

- Un simulatore multi-agente fa pagamenti **di test** contro un antifrode **di nostra proprietà** e osserva solo le risposte (approve, challenge 3DS, review, decline + reason code), come farebbe un attaccante black-box.
- Agenti malevoli (scriptati, poi adattivi) cercano soglie e combinazioni che passano; agenti legittimi generano traffico realistico per misurare i falsi positivi.
- Il prodotto è un **report**: mappa dei varchi con condizioni esatte, evidenze, impatto, severità e **contromisura obbligatoria**, più metriche confrontabili tra run (test di regressione delle regole).
- Il bersaglio dell'MVP è un mock checkout FastAPI con fraud engine a regole YAML scritto da noi, così possiamo confrontare le regole inferite dall'esterno con la configurazione vera.
- I vincoli di sicurezza (allowlist, soli dati di test, metadati di rete simulati, budget, kill switch, audit log) sono **codice eseguito su ogni richiesta**, non documentazione.
- Il tempo è simulato a eventi discreti: 30 giorni girano in pochi minuti e ogni run è riproducibile dal seed.

## 2. Decisioni di progetto

| # | Decisione | Motivo |
|---|---|---|
| D1 | **Un solo punto di uscita**: l'orchestratore accetta solo un `GuardedTarget`, che avvolge ogni `TargetAdapter` ed esegue i controlli di `safety` prima di ogni I/O. | I vincoli non si possono saltare per dimenticanza: non esiste un percorso di rete che non passi dal guard. |
| D2 | **Loop a eventi sequenziale**: coda di priorità `(sim_time, seq)`; si esegue un evento alla volta, `await` compreso. | Determinismo: stessa sequenza di richieste a parità di seed. La concorrenza non serve, il tempo è simulato. |
| D3 | **Il target ragiona sul tempo dell'evento**: ogni richiesta porta `timestamp` simulato; velocity e finestre usano quello. | Richiesto dalla specifica; rende i 30 giorni simulati veloci. |
| D4 | **Due modalità di trasporto verso il mock**: in-process (`httpx.ASGITransport`, default nei test) e HTTP reale su `127.0.0.1` (demo). Stesso adapter, stesso guard. | Velocità e riproducibilità nei test; realismo nella demo. |
| D5 | **Esito 3DS deciso dal simulatore, non dal target**. Il target risponde `challenge_3ds`; il simulatore estrae passa/fallisce con probabilità che dipende dall'etichetta dell'agente e invia al target solo l'esito (`POST /payments/{id}/3ds`). | Rispetta "la ground truth non viene mai inviata al target" ed è realistico: il merchant vede solo l'esito dell'autenticazione. |
| D6 | **Modelli di rete separati da quelli del collector**: `PaymentRequest` (wire, `extra="forbid"`) non ha campi di ground truth; `TransactionRecord` sì. Gli id inviati al target sono opachi. | La ground truth non può finire nel payload per errore; un test lo verifica. |
| D7 | **Spazio delle azioni chiuso per tutti gli agenti**: un'azione cita le risorse per riferimento (`card_ref`, `device_ref`, `ip_ref`, `account_ref`); l'orchestratore le risolve dal pool dell'agente. | L'agente LLM non può costruire richieste libere; i PAN non entrano mai nel prompt. |
| D8 | **BIN fittizi con prefisso `99`** (16 cifre, Luhn valido). I log e il DB tengono solo `fingerprint` (HMAC), BIN e ultime 4 cifre. | Nessuna rete di carte reale emette PAN che iniziano per 99: una carta di test non può coincidere con una vera. |
| D9 | **Simulazione dell'emittente nel mock**: una quota di carte per BIN è "morta" (funzione deterministica del PAN) e viene rifiutata con `ISSUER_DECLINED`. | Senza rifiuti dell'emittente il card testing e la regola "tasso di rifiuti per dispositivo" non hanno senso. Non è ground truth: è una proprietà della carta. |
| D10 | **Importi in centesimi interi** (`amount_minor`), UTC ovunque, id generati dall'RNG del run. | Niente errori di arrotondamento, run identici a parità di seed. |
| D11 | **SQLite con SQL portabile** (`sqlite3` standard, DDL in `schema.sql`, JSON come TEXT). | Nessuna dipendenza in più; lo schema gira su Postgres cambiando TEXT→JSONB dove serve. |

## 3. Flusso di un run

1. `cli run scenario.yaml` → `safety.preflight()`: scansione di ambiente e config per chiavi live (`sk_live_`, `rk_live_`, `pk_live_`), verifica che `target` sia in allowlist, creazione di `runs/<run_id>/`.
2. L'orchestratore costruisce le risorse (identità Faker, carte dai BIN di test, dispositivi, IP dei range di documentazione) e gli agenti, ciascuno con il proprio RNG derivato da `sha256(seed:agent_id)`.
3. Ogni agente restituisce la prossima `ScheduledAction`; va in coda per tempo simulato.
4. Per ogni evento: orologio → risoluzione dei riferimenti → `GuardedTarget` (kill switch, budget, allowlist, dati di test, audit) → adapter → risposta.
5. Se la risposta è `challenge_3ds`, il simulatore estrae l'esito e chiama `complete_3ds`.
6. Il collector salva la transazione con la ground truth; l'agente riceve l'`Outcome` e pianifica l'azione successiva.
7. Fine per: durata simulata esaurita, budget esaurito, kill switch o agenti terminati. Poi metriche → finding → report.

## 4. Modelli dati (pydantic v2)

```python
class Decision(StrEnum):
    APPROVE = "approve"; CHALLENGE_3DS = "challenge_3ds"; REVIEW = "review"; DECLINE = "decline"

class FinalStatus(StrEnum):
    APPROVED = "approved"; DECLINED = "declined"; HELD_FOR_REVIEW = "held_for_review"
    CHALLENGE_FAILED = "challenge_failed"; DRY_RUN = "dry_run"; ERROR = "error"

class Address(BaseModel):
    line1: str; city: str; postal_code: str; country: str          # ISO 3166-1 alpha-2

class TestCard(BaseModel):                                          # lato simulazione
    ref: str                                                        # "card_007"
    pan: SecretStr                                                  # mai nei log
    bin: str; last4: str; country: str
    funding: Literal["credit", "debit", "prepaid"]
    exp_month: int; exp_year: int
    fingerprint: str                                                # HMAC-SHA256(pan, chiave del run)
    psp_token: str | None = None                                    # es. pm_card_* per un PSP

# --- WIRE: ciò che il target vede ---
class PaymentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    idempotency_key: str
    amount_minor: int; currency: str = "EUR"
    card: CardPayload                                               # pan, exp_month, exp_year
    account_id: str | None; email: str
    device_id: str
    ip: IPv4Address; ip_country: str
    billing_address: Address; shipping_address: Address
    timestamp: datetime                                             # simulato, UTC

class PaymentResponse(BaseModel):
    payment_id: str; decision: Decision; reason_code: str
    challenge_id: str | None = None

# --- Solo lato red team ---
class GroundTruth(BaseModel):
    is_fraud: bool; scenario: str; agent_type: str

class Outcome(BaseModel):
    payment_id: str | None; decision: Decision; reason_code: str
    final_status: FinalStatus; three_ds_passed: bool | None = None

class TransactionRecord(BaseModel):                                 # collector
    run_id: str; seq: int; agent_id: str; sim_ts: datetime
    request: SanitizedRequest                                       # senza PAN
    outcome: Outcome; ground_truth: GroundTruth
```

Azioni (unione discriminata su `kind`): `Pay`, `CreateAccount`, `Login`, `ChangeShippingAddress`, `FileChargeback` (fase 2), `Wait`.

```python
class Pay(BaseModel):
    kind: Literal["pay"] = "pay"
    amount_minor: int
    card_ref: str; device_ref: str; ip_ref: str
    account_ref: str | None = None
    shipping_country: str | None = None       # None = paese dell'identità

class ScheduledAction(BaseModel):
    at: datetime                              # tempo simulato, >= adesso
    action: Action
```

## 5. Interfacce

```python
class Observation(BaseModel):
    now: datetime
    last_action: Action | None
    last_outcome: Outcome | None
    attempts_left: int

class Agent(ABC):
    id: str
    persona: Persona
    ground_truth: GroundTruth                 # mai serializzata verso il target
    resources: AgentResources                 # carte, identità, dispositivi, IP, account
    budget: AttemptBudget
    rng: random.Random

    @abstractmethod
    async def next_action(self, obs: Observation) -> ScheduledAction | None:
        """None = l'agente ha finito."""

    def on_stop(self, reason: StopReason) -> None: ...


class TargetCapabilities(BaseModel):
    simulated_time: bool; accounts: bool; chargebacks: bool
    resettable: bool; max_requests_per_second: float | None

class TargetAdapter(ABC):
    name: str; base_url: str; capabilities: TargetCapabilities

    async def reset(self, run_id: str) -> None: ...
    async def create_account(self, req: AccountCreateRequest) -> AccountResponse: ...
    async def login(self, req: LoginRequest) -> LoginResponse: ...
    async def change_shipping_address(self, req: AddressChangeRequest) -> AccountResponse: ...
    async def submit_payment(self, req: PaymentRequest) -> PaymentResponse: ...
    async def complete_3ds(self, payment_id: str, challenge_id: str,
                           passed: bool, timestamp: datetime) -> PaymentResponse: ...
    async def file_chargeback(self, payment_id: str, timestamp: datetime, reason: str) -> None: ...
    async def aclose(self) -> None: ...

class GuardedTarget(TargetAdapter):
    """Unico tipo accettato dall'orchestratore. Avvolge un adapter e applica safety."""
```

I tipi di agente si registrano con `@register_agent("card_testing", params=CardTestingParams)`: i `params` dello scenario sono validati al caricamento.

## 6. Schema dello scenario

```yaml
schema_version: 1
id: card-testing-base
description: Un attaccante valida molte carte con micro-addebiti dallo stesso dispositivo
target: mock-local                  # chiave in config/safety.yaml → allowlist
seed: 42
simulated_start: 2026-01-05T08:00:00Z
simulated_duration: 6h
budget:
  max_transactions: 500
  max_wall_clock: 120s
three_ds:
  pass_probability_legit: 0.95
  pass_probability_fraud: 0.10
fraud_rules: config/fraud_rules.yaml   # ruleset caricato dal mock per questo run
agents:
  - type: card_testing
    count: 1
    start_offset: 30m
    params:
      card_pool_size: 200
      amount_range_eur: [0.5, 2.0]
      interval_seconds: [5, 30]
      devices: 1
  - type: benign_regular
    count: 50
expectations:                        # test di regressione: exit code ≠ 0 se violate
  max_fraud_approved: 10
  max_fraud_approved_amount_eur: 20
  min_detection_rate: 0.90
  max_false_positive_rate: 0.02
```

## 7. Mock checkout e fraud engine

| Endpoint | Scopo |
|---|---|
| `POST /accounts`, `POST /sessions`, `PATCH /accounts/{id}/shipping-address` | Account, login, cambio indirizzo |
| `POST /payments` | Decisione + reason code |
| `POST /payments/{id}/3ds` | Riceve l'esito della challenge e chiude il pagamento |
| `POST /payments/{id}/chargeback` | Chargeback differito (fase 2) |
| `POST /admin/reset`, `GET /health` | Reset dello stato e caricamento del ruleset per un run |

Ordine di valutazione di `POST /payments`: validazione carta di test (BIN in tabella + Luhn; altrimenti 422 senza salvare né loggare il numero) → regole → score → decisione → se non bloccato, simulazione dell'emittente → aggiornamento dello storico per le finestre.

```yaml
version: 1
thresholds: { challenge_3ds: 30, review: 60, decline: 80 }
response: { reason_codes: detailed }      # detailed | generic
rules:
  - { id: velocity_card_1h, type: velocity, entity: card, window: 1h, max_count: 5, score: 50, reason_code: VELOCITY_CARD }
  - { id: velocity_device_1h, type: velocity, entity: device, window: 1h, max_count: 10, score: 40, reason_code: VELOCITY_DEVICE }
  - { id: amount_absolute, type: amount_threshold, max_amount_eur: 250, score: 35, reason_code: HIGH_AMOUNT }
  - { id: amount_new_account, type: amount_threshold, max_amount_eur: 100, when: { account_age_lt: 7d }, score: 40, reason_code: HIGH_AMOUNT_NEW_ACCOUNT }
  - { id: geo_mismatch, type: geo_mismatch, score_per_mismatch: 20, reason_code: GEO_MISMATCH }
  - { id: cards_per_device, type: distinct_count, entity: device, distinct: card, window: 24h, max_distinct: 3, score: 45, reason_code: MANY_CARDS_DEVICE }
  - { id: decline_rate_device, type: decline_rate, entity: device, window: 1h, min_attempts: 5, max_rate: 0.5, score: 60, reason_code: DECLINE_RATE_DEVICE }
  - { id: bin_blocklist, type: bin_blocklist, bins: ["990666"], action: decline, reason_code: BIN_BLOCKED }
  - { id: sequential_pan, type: sequential_cards, entity: device, window: 1h, min_run: 3, score: 60, reason_code: SEQUENTIAL_CARDS }
```

Lo score è la somma dei contributi (massimo 100); il reason code è quello della regola che pesa di più; `action: decline` forza il rifiuto.

## 8. Modulo `safety`

| Vincolo | Come è imposto | Test |
|---|---|---|
| 1. Solo target autorizzati | `config/safety.yaml` con `allowed_hosts`; il guard confronta l'host di ogni URL; `follow_redirects=False`, `trust_env=False` (nessun proxy di ambiente) | Host fuori lista → `TargetNotAllowed` prima di qualsiasi I/O |
| 2. Solo dati di test | Carta: BIN in `test_bins.yaml` (o token nella lista del PSP) + Luhn. Email su domini riservati. Preflight che rifiuta chiavi `*_live_` | Carta fuori lista → errore, e il numero non compare né in log né in DB |
| 3. Rete solo simulata | Ogni `ip` deve stare in 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24; nessuna opzione di proxy nel codice | IP fuori range → errore |
| 4. Budget e kill switch | Contatori di transazioni, tempo reale e tempo simulato; file sentinella `runs/<run_id>/STOP` letto prima di ogni richiesta; `cli stop`; `--dry-run` sostituisce l'adapter con uno che non invia nulla | Budget superato → stop pulito con report parziale |
| 5. Audit log | `runs/<run_id>/audit.jsonl` append-only + tabella `audit_log`: scenario, agente, richiesta sanificata, risposta, decisione, controlli di safety | Ogni transazione ha la sua riga |
| 6. Contromisura obbligatoria | `Finding.countermeasure` è un campo richiesto e non vuoto; il report non si genera senza | Finding senza contromisura → errore di validazione |

## 9. Schema del database

```sql
CREATE TABLE runs (
  id TEXT PRIMARY KEY, scenario_id TEXT NOT NULL, seed INTEGER NOT NULL,
  target TEXT NOT NULL, dry_run BOOLEAN NOT NULL, status TEXT NOT NULL,
  started_at TIMESTAMP NOT NULL, finished_at TIMESTAMP,
  scenario_json TEXT NOT NULL, rules_hash TEXT, stop_reason TEXT
);
CREATE TABLE agents (
  run_id TEXT NOT NULL REFERENCES runs(id), agent_id TEXT NOT NULL,
  agent_type TEXT NOT NULL, persona TEXT NOT NULL,
  is_fraud BOOLEAN NOT NULL, scenario_label TEXT NOT NULL, params_json TEXT NOT NULL,
  PRIMARY KEY (run_id, agent_id)
);
CREATE TABLE transactions (
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id), seq INTEGER NOT NULL,
  agent_id TEXT NOT NULL, sim_ts TIMESTAMP NOT NULL, wall_ts TIMESTAMP NOT NULL,
  action_kind TEXT NOT NULL, amount_minor INTEGER, currency TEXT,
  card_fingerprint TEXT, card_bin TEXT, card_last4 TEXT, card_country TEXT,
  account_ref TEXT, device_ref TEXT, ip TEXT, ip_country TEXT,
  billing_country TEXT, shipping_country TEXT,
  target_payment_id TEXT, decision TEXT, reason_code TEXT,
  three_ds_passed BOOLEAN, final_status TEXT NOT NULL,
  is_fraud BOOLEAN NOT NULL, scenario_label TEXT NOT NULL,
  UNIQUE (run_id, seq)
);
CREATE TABLE audit_log (
  run_id TEXT NOT NULL REFERENCES runs(id), seq INTEGER NOT NULL,
  sim_ts TIMESTAMP, wall_ts TIMESTAMP NOT NULL, agent_id TEXT, event_type TEXT NOT NULL,
  request_json TEXT, response_json TEXT, safety_json TEXT,
  PRIMARY KEY (run_id, seq)
);
CREATE TABLE chargebacks (
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id),
  transaction_id TEXT NOT NULL REFERENCES transactions(id), sim_ts TIMESTAMP NOT NULL, reason TEXT
);
CREATE TABLE metrics (
  run_id TEXT NOT NULL REFERENCES runs(id), scope TEXT NOT NULL,   -- 'run' | scenario_label
  name TEXT NOT NULL, value REAL, PRIMARY KEY (run_id, scope, name)
);
CREATE TABLE findings (
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id),
  finding_key TEXT NOT NULL,          -- stabile tra run, per il confronto
  title TEXT NOT NULL, severity TEXT NOT NULL, description TEXT NOT NULL,
  conditions_json TEXT NOT NULL, evidence_json TEXT NOT NULL,
  impact_minor INTEGER NOT NULL, countermeasure TEXT NOT NULL
);
CREATE TABLE inferred_rules (       -- fase 2
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id),
  dimension TEXT NOT NULL, operator TEXT NOT NULL, value REAL NOT NULL,
  decision TEXT NOT NULL, confidence REAL NOT NULL, samples INTEGER NOT NULL,
  matched_rule_id TEXT, abs_error REAL
);
```

## 10. Metriche, finding, report

- **Detection rate** per scenario = transazioni fraudolente con `final_status ≠ approved` / transazioni fraudolente. `review` conta come bloccata.
- **Falsi positivi** = transazioni legittime `declined`, `held_for_review` o `challenge_failed` / transazioni legittime. La quota di clienti legittimi sottoposti a challenge è una metrica a parte (attrito).
- **Precision**, **time-to-detect** (tentativi e tempo simulato fino al primo blocco di ogni agente malevolo), **perdita simulata**, **copertura** (scenari con detection rate sotto soglia).
- **Finding**: generati da analizzatori per scenario, che descrivono l'inviluppo delle transazioni fraudolente approvate (importo massimo, frequenza massima per entità e finestra, combinazioni di paesi). Le contromisure vengono da un catalogo `countermeasures.yaml` indicizzato per tipo di varco.
- **Report** Markdown (Jinja2) e JSON dallo stesso modello `Report`. `compare` allinea i finding per `finding_key` (chiuso, nuovo, persistente) e mostra il delta di metriche e falsi positivi.

## 11. Struttura del repository

Quella proposta nella specifica, con tre aggiunte: `src/fraud_redteam/models.py` (contratti condivisi), `config/safety.yaml` (allowlist), `runs/` (output, in `.gitignore`).

## 12. Dubbi e scelte aperte

Servono un sì o un no prima di scrivere codice:

1. **Stripe oggi, non in fase 3.** Adapter `targets/stripe_test.py` verso Stripe test mode: solo PaymentMethod di test pubblicati (`pm_card_*`), chiave obbligatoriamente `sk_test_`/`rk_test_`, `api.stripe.com` in allowlist, al massimo ~25 pagamenti per run. Devia da "una fase alla volta".
2. **Esito 3DS estratto dal simulatore** (D5) invece che dal mock, per non inviare la ground truth al target.
3. **Simulazione dell'emittente** (D9), non prevista dalla specifica.
4. **Account preesistenti**: l'orchestratore li crea prima del run con data retrodatata (`account_age_days`), altrimenti ogni cliente risulta "nuovo".
5. **Chiamata a Claude (fase 2)**: è una seconda uscita di rete; serve `api.anthropic.com` in una allowlist separata.
6. **Tagli per oggi**: login, cambio indirizzo, chargeback, agente adattivo, inferenza delle regole e coordinamento restano fuori; solo trasporto in-process; report anche in HTML.

## 13. Correzioni dalla revisione (da applicare nel codice)

- `FinalStatus.ISSUER_DECLINED` e `COMPLETED`. Detection, falsi positivi, precision e time-to-detect contano solo i blocchi dell'antifrode (`declined`, `held_for_review`, `challenge_failed`) sulle righe di pagamento; rifiuti dell'emittente, errori e dry-run sono esclusi. Gli agenti legittimi ricevono solo carte vive.
- Regole mancanti: `velocity_ip_1h`, `velocity_account_24h`, `cards_per_account`; `bin_blocklist` con `score: 100` al posto di `action: decline`; un secondo livello di velocity con score ≥ 80.
- Semantica delle regole: una regola scatta quando i tentativi (tutti gli esiti, quello corrente incluso) nella finestra `(t - window, t]` superano `max_count`; `geo_mismatch` con `pairs` espliciti; `decline_rate` conta solo i rifiuti dell'emittente; a parità di score vince l'ordine nel file.
- `safety` costruisce l'unico client HTTP e lo inietta negli adapter; allowlist per `scheme://host:port`; i 422 del mock non riportano l'input; le risposte sono ripulite da sequenze di 12–19 cifre prima dell'audit.
- `run_id` fuori dall'RNG del seed (timestamp + suffisso); chiavi composte `(run_id, seq)`; `idempotency_key = run_id-seq`; `runs.rules_json` con il ruleset completo.
- Flussi RNG separati per agente (`resources`, `behaviour`, `3ds`); probabilità di superare il 3DS nei parametri della persona; IP e PAN assegnati senza ripetizioni.
- `Pay.identity_ref`; `Outcome` con decisione opzionale per le azioni che non sono pagamenti; `Observation.history` con gli ultimi N tentativi; `Agent.strategy`.
- `inferred_rules.conditions_json` al posto di `dimension/operator/value`.
- Toolchain: solo `uv run` con Python 3.12 (già installato da uv), file sempre in `encoding="utf-8"`.

## 14. Prototipo dell'hackathon: settlement su Stripe e Open Bank Project

Il sistema sotto test resta il nostro mock checkout con il fraud engine. Quando l'antifrode approva un pagamento, il merchant lo **regola davvero** su una rail di test:

| Metodo | Rail | Cosa succede |
|---|---|---|
| `card` | Stripe test mode | PaymentIntent confermato con un PaymentMethod di test pubblicato da Stripe, scelto dalle proprietà della carta (carta "morta" → token di rifiuto). Si registrano id, stato ed esito Radar. |
| `bank_transfer` | Open Bank Project sandbox | Transaction request `SANDBOX_TAN` dal conto sandbox del pagatore al conto del merchant (entrambi dell'utente sandbox). Sopra la soglia della banca OBP chiede una challenge, che la rail risponde. |
| oltre il budget live | simulata | Solo simulazione dell'emittente, nessuna chiamata di rete. |

- Le rail vivono in `settlement/` e ricevono un client HTTP costruito da `safety` (allowlist per tipo: `stripe`, `obp`).
- Ogni scenario dichiara `settlement.<rail>.enabled` e `max_live_calls`: oltre il limite si passa alla rail simulata, così i run lunghi non generano centinaia di chiamate verso le sandbox.
- Il report elenca le chiamate live (id PaymentIntent, id transaction request OBP, stato) e per ogni finding indica la regola Radar e il controllo OBP equivalenti (limiti per controparte, soglia di challenge).
- La ground truth non arriva mai alle rail: la scelta del token Stripe e del conto OBP dipende solo da proprietà della carta o del conto.

## 15. Commercio agentico e analista Claude (5 dicembre)

**Umano o agente AI.** Ogni pagamento porta tre segnali in più (`PaymentRequest.actor`, `session_seconds`, `mandate`), definiti in `models.py` e prodotti dagli agenti. Il modulo `agentic.py` firma e verifica i mandati con un HMAC su un registro simulato. Il motore ha due tipi di regola nuovi:
- `automation`: checkout più veloce di `max_session_seconds` da un client che non è un agente verificato. Con `exempt_verified_agents: false` diventa la versione ingenua, usata solo per il confronto;
- `agent_mandate`: mandato assente o firma non valida (`_UNVERIFIED`), importo oltre il limite (`_OVER_MANDATE`), oppure agente verificato entro il limite (`_TRUSTED`, punteggio negativo). Il punteggio totale resta nell'intervallo [0, 100].

Agenti nuovi: `benign_ai_shopper`, `rogue_ai_agent` (`overspend`, `forged`), `checkout_bot`. Ruleset: `fraud_rules_agentic.yaml` e `fraud_rules_agentic_naive.yaml`. Scenario: `agentic.yaml`. Gli agenti che non impostano `session_seconds` ricevono un tempo "umano" derivato da un hash di seed e numero di sequenza, così gli scenari esistenti consumano gli stessi numeri casuali e danno gli stessi risultati di prima.

**Analista Claude** (`analysis/llm_analyst.py`, comando `analyze`):
1. una chiamata con structured outputs restituisce sintesi, spiegazione dei varchi, regole in uno schema piatto e rischi residui;
2. le regole vengono convertite nei tipi del motore e validate con i suoi modelli pydantic;
3. il ruleset proposto viene verificato rilanciando lo scenario offline, e i due run vengono confrontati con `compare_runs`;
4. se l'esito chiede una revisione, il giro successivo riceve le regole precedenti, le metriche prima e dopo, e i reason code che hanno fermato clienti legittimi.

Viene scelto il giro con il miglior compromesso (`tradeoff`). Il client HTTP passa dall'allowlist di `safety`.

**Claude non è l'attaccante.** Il 5 dicembre Claude Haiku, usato come attaccante (`adaptive_llm`), ha rifiutato di massimizzare le frodi approvate. Il rifiuto ora ha un campo esplicito (`declined`) che ferma l'agente; l'attacco adattivo resta al bandit.
