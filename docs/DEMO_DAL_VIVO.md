# Demo dal vivo: Fraud Red Team (2 min 45)

Provata in locale: il comando `showcase` gira **offline in circa 5 secondi** e dà sempre gli stessi numeri (seed fisso).

## 1. Prima di salire sul palco (5 minuti)

**Un solo comando per entrare nella cartella e preparare l'ambiente** (una volta sola, già fatto su questo Mac):

```bash
cd "/Users/enkida/Library/Mobile Documents/com~apple~CloudDocs/Bomba 1 enki-fra/Progetto-di-openbank"
```

```bash
export UV_PROJECT_ENVIRONMENT="$HOME/.venvs/redteam"
```

```bash
uv sync
```

Poi:
1. **Terminale con font grande** (almeno 20 pt), già dentro la cartella e con l'`export` fatto.
2. **Lancia il comando una volta** (vedi sotto) così i report esistono già. Apri **nel browser, in schede già pronte**:
   - il **report dell'agentico**: `runs/<ultimo run agentic>/report.html`;
   - il **confronto prima/dopo**: `runs/compare_..._vs_.../compare.html` (quello più recente dell'agentico).
3. **Video di riserva** della demo, già sul desktop.
4. **Hotspot del telefono** acceso. Il comando è offline, ma serve per tutto il resto.
5. **Chiudi** notifiche, Slack, WhatsApp.

> Non usare `uv run` senza l'`export`: la cartella `.venv` dentro iCloud è rotta e lenta.

## 2. Il comando della demo

```bash
uv run fraud-redteam showcase --no-open
```

Dura circa 5 secondi e stampa questo, che è quello che racconti:

| | Prima | Dopo |
|---|---|---|
| **Agenti AI**: punteggio di protezione | 85,0 | **96,1** |
| Frodi che passano | € 2.726 | **€ 482** |
| Clienti onesti persi | € 297 | € 297 |
| Frodi fermate | 75,8% | 94,5% |
| **Truffe classiche**: punteggio | 87,4 | 92,3 |
| Frodi che passano | € 2.040 | € 924 |

Per lanciare solo l'agentico, se vuoi un output più corto:

```bash
uv run fraud-redteam run config/scenarios/agentic.yaml --rules config/fraud_rules_agentic.yaml --offline
```

## 3. Copione

**0:00–0:20 · Problema** (pagina del sito sullo schermo)
> "Gli agenti AI stanno iniziando a pagare al posto nostro. Ma gli antifrode di oggi sono scritti per le persone: o bloccano gli assistenti onesti o lasciano passare quelli ingannati. E lo scopri solo dopo aver perso soldi."

**0:20–0:40 · Cosa facciamo**
> "Fraud Red Team è un crash test per l'antifrode. Truffatori finti e clienti onesti finti, anche assistenti AI, in una copia sicura. Ti diciamo in euro cosa va storto."

**0:40–1:20 · Demo** (terminale: lanci `showcase`)
> "Lancio un test. Vedete gli attacchi: carte rubate, pagamenti spezzati e un assistente AI ingannato da istruzioni nascoste nell'inserzione di un venditore."

Quando finisce, leggi la riga dell'agentico:
> "Con le regole di base: 85 su 100, passano 2.700 euro di frodi."

**1:20–2:00 · Dopo le correzioni** (apri la scheda `compare.html`)
> "Applichiamo le correzioni e rifacciamo lo stesso attacco: 96 su 100, le frodi scendono a 482 euro, e i clienti onesti persi restano 297. Ogni buco ha la sua correzione scritta."

Nella scheda del report (prima della correzione) fai vedere, in ordine: il **punteggio**, i **due numeri in euro affiancati**, **un weak spot** con la sua "Fix" e la regola per Stripe Radar e per Open Bank Project.

**2:00–2:25 · È reale**
> "Non è solo simulazione: nel run dal vivo abbiamo regolato 10 pagamenti su Stripe in modalità test e 8 bonifici completati sul sandbox di Open Bank Project, con gli ID nel report."

**2:25–2:45 · Chiusura**
> "Chi lo compra: i team antifrode di banche, PSP e marketplace, a ogni modifica di una regola. **Fraud Red Team: il crash test per l'era degli agenti AI.**"

## 4. Se qualcosa va storto

| Problema | Cosa fai |
|---|---|
| Il comando non parte | Passa al report già aperto: "ecco un run di poco fa". Poi il video |
| Il terminale si blocca | `Ctrl+C`, riprova una volta. Se no, video |
| Chiedono "è tutto simulato?" | "Sì, ed è voluto: nessun dato reale, nessun rischio. Rifacibile con un comando e lo stesso seed." |
| Chiedono dei varchi ancora aperti | "Il report li elenca. Il prossimo giro li chiude: è proprio il punto." |
| Chiedono del machine learning | "L'antifrode è a regole. L'attaccante si adatta con un algoritmo, e un analista AI propone le regole che il simulatore verifica." |

## 5. Cosa NON dire
- Non dire che "impara da solo": l'analista propone, il simulatore verifica, una persona decide.
- Non dire che i numeri sono "reali": sono su dati sintetici.
- Non dire "compliant" con una normativa.
- Non dire che usate un modello di ML antifrode: l'antifrode è a regole.

## 6. Da sapere
- Lo stile del sito e l'inglese sono **modifiche locali** al repository (branch `design/report-style`, **non ancora salvate né pubblicate**): vanno bene per la demo su questo Mac, ma non sono su GitHub.
- L'esecuzione **live** su Stripe e OBP richiede le chiavi nel `.env`: non serve per la demo, perché `showcase` è offline.
