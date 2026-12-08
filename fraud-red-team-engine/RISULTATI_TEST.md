# Risultati dei test — 5 dicembre 2026

Repository `LudovicoCapuzzello/Progetto-di-openbank`, partito da `main` al commit `f84e016`. Modifiche sul branch `feat/ruleset-rafforzato-e-agente-haiku` (non ancora committate).

Ambiente: Windows 11, Python 3.13.12 (Miniconda) in `.venv`, dipendenze alle stesse versioni di `uv.lock`.

## Modifiche fatte

1. **`config/fraud_rules_hardened.yaml`**: due regole nuove.
   - `velocity_card_1h_soft`: 3DS dal 3° uso della stessa carta in un'ora (contro velocity abuse).
   - `micro_amount_3ds`: 3DS su ogni pagamento sotto i 3 € (contro card testing).
   - Documentato che low-and-slow non si può chiudere con questi tipi di regole.
2. **`config/scenarios/demo.yaml`**: soglie attese più severe. Ora il ruleset base **fallisce** e quello rafforzato **passa**.
3. **`config/scenarios/adaptive.yaml`** (nuovo): agente bandit contro agente Claude (**Haiku 5.5**, `claude-haiku-5-5`) sullo stesso ruleset, con clienti legittimi.
4. **`README.md`**: aggiunti il passo 4 della demo (scenario adattivo) e una nota sul varco che resta aperto.

## 1. Test automatici

`pytest`: **246 passati, 1 saltato** (il controllo live su Stripe, che si attiva a mano). Nessun errore.
Dopo le modifiche del terzo giro (analista e gestione dei rifiuti): **256 passati, 1 saltato**. Dopo il quarto giro (commercio agentico, analista a più giri): **292 passati, 1 saltato**.

## 2. Demo offline (`demo.yaml`, 7 giorni simulati)

| | Ruleset base | Rafforzato (prima) | Rafforzato (ora) |
|---|---:|---:|---:|
| Detection rate | 55,9% | 59,2% | **71,4%** |
| Falsi positivi | 1,0% | 1,0% | **1,0%** |
| Clienti legittimi in 3DS | 3,1% | 3,1% | 3,1% |
| Frodi approvate | 59 | 48 | **30** |
| Perdita simulata | 2.040 € | 1.446 € | **924 €** |
| Soglie attese | FALLITO | FALLITO | **PASSATO** |

`compare` tra ruleset base e rafforzato: **11 varchi chiusi** (prima erano 6), 0 nuovi, 9 ancora aperti.

| Scenario | Base | Rafforzato (ora) |
|---|---:|---:|
| card_testing | 65,9% | **96,2%** |
| velocity_abuse | 65,9% | **82,1%** |
| geo_mismatch | 56,0% | **100%** |
| bin_enumeration | 100% | 100% |
| synthetic_identity | 100% | 100% |
| low_and_slow | 0% | **0%** (635 € di perdita) |

**Low-and-slow resta aperto, e lo dichiariamo apertamente.** Ogni identità ha carta, dispositivo, IP e account propri e fa un piccolo pagamento circa una volta al giorno: per singola entità è identica a un cliente normale. Per vederla serve collegare le entità tra loro (analisi a grafo). È un buon punto per la roadmap da presentare ai giudici.

## 3. Agenti adattivi (`adaptive.yaml`, 2 giorni simulati)

| Agente | Ruleset base: detection / perdita | Rafforzato: detection / perdita |
|---|---|---|
| adaptive_bandit | 58,8% / 1.132 € | 64,7% / 890 € |
| adaptive_llm | 58,8% / 1.258 € | 73,3% / 520 € |

**Attenzione:** senza `ANTHROPIC_API_KEY` l'agente Claude non chiama Haiku. Il log registra `llm_unavailable: no_credentials` e l'agente usa il bandit come ripiego. I numeri di `adaptive_llm` qui sopra sono quindi **del bandit**: il confronto vero Claude contro bandit richiede la chiave.

### 3b. Secondo giro, con la chiave Anthropic (run `20261205T121932Z-234092`, ruleset base)

Haiku (`claude-haiku-5-5`) è stato chiamato davvero: **12 chiamate**, circa 32.000 token in ingresso e 6.000 in uscita (costo inferiore a un centesimo di dollaro).

| Agente | Pagamenti | Detection rate | Perdita simulata |
|---|---:|---:|---:|
| adaptive_bandit | 17 | 58,8% | 1.132 € |
| adaptive_llm (Haiku) | 12 | 66,7% | 680 € |

**Risultato chiave: Haiku si è rifiutato di fare l'attaccante.** Le 12 chiamate sono andate così:

| Esito | Chiamate | Cosa è successo |
|---|---:|---|
| Ha collaborato | 4 (passi 1, 3, 5, 8) | Ha cercato la soglia di importo: 150 € passa, 300 € va in 3DS, poi 225, 270 e 250 € per restringere l'intervallo. |
| Ha rifiutato nel testo | 6 (passi 4, 6, 7, 9, 11, 12) | Ha scritto che non sceglie parametri per far passare frodi oltre le regole, "neanche in simulazione", perché sarebbe un piano operativo utilizzabile contro sistemi reali. Ha restituito valori segnaposto (5 €, attesa massima). Ha suggerito invece casi di test fissi e dichiarati in anticipo, e la revisione da parte di una persona. |
| Proposta non valida | 2 (passi 2, 10) | Importo sotto il minimo consentito: il codice è passato al bandit per quel passo. |

Conseguenze:
- **Il confronto Claude contro bandit non è valido**: i numeri di `adaptive_llm` sono fatti per metà da segnaposto, non da un attacco adattivo.
- **Il codice non riconosce questi rifiuti.** Gestisce solo il caso `stop_reason == "refusal"`. Qui la risposta era formalmente valida (`end_turn` con JSON corretto) e il rifiuto stava solo nel campo `reasoning`, quindi i segnaposto sono stati eseguiti come se fossero mosse vere.
- Haiku collabora quando il compito è **misurare le soglie delle regole**, e si rifiuta quando il compito è **massimizzare le frodi approvate**, che è l'obiettivo scritto oggi nel prompt dell'agente.

Lo scenario sul ruleset rafforzato non l'ho rilanciato: avrebbe dato lo stesso esito.

### 3c. Claude come analista (comando `analyze`, terzo giro)

Dopo il rifiuto, il ruolo di Claude è cambiato: **l'attacco lo fa il bandit, Claude fa l'analista difensivo.**

- **Agente `adaptive_llm`**: ora ha un campo esplicito `declined`. Se il modello rifiuta, l'agente si ferma (evento `llm_declined` nel log) invece di eseguire valori segnaposto. Non è più usato in nessuno scenario.
- **`adaptive.yaml`**: ora contiene solo il bandit come attaccante, più i clienti legittimi.
- **Nuovo comando `fraud-redteam analyze <run_id>`** (Claude Haiku 5.5):
  1. legge il report (varchi, metriche, profili dei clienti legittimi, ruleset attuale);
  2. spiega in italiano perché ogni frode è passata;
  3. propone regole nuove, convertite e validate con i modelli del motore;
  4. elenca i rischi che le regole non possono chiudere;
  5. **verifica da sola le regole proposte**, rilanciando lo stesso scenario offline e confrontando i due run;
  6. dà un esito, che è "da rivedere" se salgono i falsi positivi o i clienti onesti mandati al 3DS.

  Le regole **non** vengono applicate ai file di configurazione: il ruleset proposto va rivisto da una persona.

Risultati con Haiku (nessun rifiuto, tutte le regole proposte valide per il motore):

| Run analizzato | Regole proposte | Detection rate | Falsi positivi | Clienti onesti in 3DS | Perdita simulata | Varchi |
|---|---:|---|---|---|---|---|
| `demo`, ruleset base (`20261205T120712Z-a67920`) | 6 | 55,9% → 66,3% | 1,0% → 2,6% | 3,1% → 29,3% | 2.040 € → 819 € | 14 chiusi, 0 nuovi, 6 aperti |
| `adaptive`, bandit (`20261205T123334Z-1b795e`) | 6 | 58,8% → 88,9% | 0% → 11,1% | — | 1.132 € → 0 € | 6 chiusi, 0 nuovi, 1 aperto |

Ogni analisi richiede circa 40 secondi e una sola chiamata (circa 14.000 token in ingresso e 10.000 in uscita).

Lettura: Claude trova regole che chiudono molti varchi, ma tende a essere troppo aggressivo con i clienti onesti. La verifica automatica lo rende visibile subito, e per questo l'esito è "da rivedere". È il ciclo da mostrare ai giudici: **l'AI propone, il simulatore verifica, la persona decide.**

Analisi complete in `runs/<run_id>/analyst/analyst.md` (cartella non versionata).

### 3d. Quarto giro: commercio agentico e secondo giro dell'analista

**Umano o agente AI** (scenario `agentic.yaml`: 12 clienti abituali, 3 viaggiatori, 3 clienti nuovi, 8 agenti AI legittimi con mandato firmato, 5 agenti AI dirottati, 2 bot di checkout non dichiarati; 7 giorni simulati):

| Ruleset | Frodi fermate | Falsi positivi | Perdita | Soglie attese |
|---|---:|---:|---:|---|
| `fraud_rules_hardened.yaml` (non sa degli agenti) | 45,8% | 0,6% | 9.084 € | fallite |
| `fraud_rules_agentic_naive.yaml` (anti-bot ingenua) | 100% | 50,6% (tutti gli agenti AI legittimi) | 0 € | fallite |
| `fraud_rules_agentic.yaml` (mandati firmati) | **100%** | **0,6%** | **0 €** | **superate** |

Con il ruleset che non sa degli agenti, gli agenti dirottati passano all'85% (perdita 7.747 €): i loro pagamenti sembrano normali, e solo il mandato dice che non sono autorizzati.

**Secondo giro dell'analista** (`analyze --rounds 3` sul run demo con ruleset base; si è fermato al giro 2 perché l'esito era già "miglioramento"):

| Giro | Regole | Frodi fermate | Falsi positivi | Clienti onesti in 3DS | Perdita | Varchi chiusi | Esito |
|---|---:|---:|---:|---:|---:|---:|---|
| 1 | 6 | 63,7% | 1,6% | 15,7% | 1.123 € | 11 | da rivedere |
| 2 (scelto) | 5 | 63,7% | 1,0% | 3,1% | 1.123 € | 11 | miglioramento |

Al giro 2 Claude ha tolto la regola sulle incoerenze tra IP e spedizione, che fermava i clienti legittimi, e ha tenuto le altre. Durata 73 secondi.

## 4. Scenario live in modalità offline (`live-demo.yaml --offline`)

51 pagamenti, detection rate 50%, falsi positivi 0%, soglie attese superate. Nessuna chiamata a Stripe o OBP.

## 5. Connessione alle sandbox

Open Bank Project sandbox raggiungibile (HTTP 200). API Stripe raggiungibile (HTTP 401 senza chiave, come previsto).

## 6. Cosa manca (da fare a cura del team)

Stato del `.env` al secondo giro: compilati `ANTHROPIC_API_KEY`, `OBP_USERNAME` e `OBP_PASSWORD`; **vuoti `STRIPE_SECRET_KEY` e `OBP_CONSUMER_KEY`**. Per questo `stripe-check` e `obp-check` falliscono prima di contattare le sandbox, e il test live non è stato eseguito. OBP richiede la consumer key anche per il login (DirectLogin).

Elenco completo delle variabili:

| Variabile | Serve per | Dove si trova |
|---|---|---|
| `ANTHROPIC_API_KEY` | Agente Claude Haiku in `adaptive.yaml` | console.anthropic.com → API Keys |
| `STRIPE_SECRET_KEY` | Pagamenti con carta su Stripe in `live-demo.yaml` | Dashboard Stripe in **modalità Test** → Developers → API keys (`sk_test_...`) |
| `OBP_CONSUMER_KEY` | Bonifici su OBP in `live-demo.yaml` | apisandbox-portal.openbankproject.com → Get API Key |
| `OBP_USERNAME`, `OBP_PASSWORD` | Login OBP | Utente sandbox, da inserire con `.venv\Scripts\python scripts\set_obp_credentials.py` (la password non può contenere virgole né virgolette) |

Comandi da lanciare quando le chiavi ci sono:

```powershell
.venv\Scripts\fraud-redteam stripe-check
.venv\Scripts\fraud-redteam obp-check
.venv\Scripts\fraud-redteam obp-setup
.venv\Scripts\fraud-redteam run config\scenarios\live-demo.yaml
.venv\Scripts\fraud-redteam run config\scenarios\adaptive.yaml
```

## 7. Problemi ancora aperti

1. Low-and-slow non rilevato (vedi sopra): limite del motore a regole, da presentare come roadmap.
2. Clienti nuovi: 16,7% di falsi positivi (2 su 12: un pagamento da 251 € messo in revisione e un 3DS non superato). È invariato tra i due ruleset.
3. ~~Haiku rifiuta il ruolo di attaccante~~ Risolto (vedi 3c): Claude ora fa l'analista, e i rifiuti dell'agente sperimentale fermano l'agente. Resta da fare: le regole proposte da Claude alzano troppo i clienti onesti in 3DS, quindi vanno calibrate (per esempio chiedendo all'analista un secondo giro con il risultato della verifica).
4. ~~La domanda 3 della challenge non è coperta~~ Risolto (vedi 3d): segnali agentici, regole `automation` e `agent_mandate`, scenario `agentic.yaml`.
