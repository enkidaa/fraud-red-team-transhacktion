# Contesto: hackathon "Hack The Transaction" e idee in valutazione

## L'evento
- **Hack The Transaction**: hackathon di un giorno a Milano (sabato 5 dicembre 2026), organizzato da Stripe Community Milan e Algoritmica, con Open Bank Project come partner tecnico.
- Sviluppo dalle 9:00 alle 16:00. Il progetto si consegna su un repository GitHub pubblico entro le 16:00, poi ci sono le demo dal vivo e la premiazione.
- Squadre di 5 persone.
- Gli organizzatori chiedono di pensare anche "fuori dagli schemi".

## La sfida: "Cyber Risk, Payments & Commerce"
Tre domande guida:
1. Come lasciare che un agente AI compri e paghi per noi restando in controllo?
2. Come intercettare le frodi senza bloccare i clienti legittimi?
3. Come distinguere una persona da un agente AI, e trattarli in modo diverso?

Temi citati: rilevamento delle frodi, identità digitale, pagamenti autonomi, agentic commerce, open banking, API di pagamento.

## Criteri di valutazione
Ogni categoria vale da 1 a 5 punti (5 = extremely good, 1 = bad):
- **Completion**: quanto è stato costruito; app funzionanti incoraggiate.
- **Business Viability and Potential**: l'idea può diventare un'attività sostenibile nel lungo periodo?
- **Challenges**: quanto risponde alla sfida.
- **Usage of tech**: quanto sono sfruttati gli strumenti messi a disposizione.
- **Technical Excellence**: quanto usa tecnologie all'avanguardia.

## Strumenti a disposizione
- **Open Bank Project (OBP)**: sandbox bancario con oltre 900 API (conti, transazioni, pagamenti, consensi, deleghe, limiti per destinatario, categorie "AI-Agent" e "Financial-Crime"). Si possono creare banche, conti e transazioni di prova. C'è un server MCP ufficiale (`https://apisandbox-mcp.openbankproject.com/mcp`) per collegarlo direttamente agli assistenti AI.
- **Stripe** in modalità test: PaymentIntent, blocco con incasso differito (`capture_method=manual`), Radar (punteggio antifrode basato su machine learning), 3D Secure, Issuing (carte virtuali con limiti), Connect (marketplace), Agent Toolkit e server MCP.
- Modelli AI (per esempio Claude) con tool use, cioè agenti che usano strumenti.

## Come funziona oggi un pagamento con carta
- Attori: cliente → negozio → processore (es. Stripe) → circuito (Visa/Mastercard) → banca del cliente.
- Fasi: autorizzazione (la banca blocca la somma) → cattura (il negozio incassa) → accredito → eventuali rimborsi o chargeback (il cliente contesta: "non l'ho autorizzato io").
- Antifrode: punteggio di rischio basato su machine learning + regole + verifica forte del cliente (3D Secure / SCA, richiesta dalla PSD2).
- Il sistema presume che a pagare sia una persona. Con gli agenti AI emergono questioni aperte:
  - la verifica forte (codice SMS, impronta) non è adatta a un agente;
  - non è chiaro chi sia responsabile se l'agente sbaglia o viene ingannato (ad esempio con una prompt injection);
  - i modelli antifrode sono allenati sul comportamento umano;
  - una carta ha un solo limite, mentre a un agente servirebbero permessi più precisi.
- I bonifici istantanei e i pagamenti in open banking sono irrevocabili: non hanno un meccanismo come il chargeback.

## Tendenze future dei pagamenti (2027–2030)
- Agenti AI che fanno acquisti per conto delle persone.
- Agenti che pagano altri agenti (machine-to-machine), senza nessun umano nel mezzo.
- Pagamenti "invisibili" fatti da dispositivi (auto, elettrodomestici, abbonamenti automatici).
- Identità digitale europea (EUDI wallet) ed euro digitale.
- Deepfake vocali e video usati per superare le verifiche di identità.
- Pagamenti istantanei diffusi ovunque: le frodi vanno fermate prima che il pagamento parta, non dopo.

## Quadro normativo
- **AI Act (UE)**: supervisione umana, trasparenza e spiegabilità delle decisioni, registrazione delle decisioni, robustezza e test dei sistemi AI. La valutazione del merito creditizio è considerata ad alto rischio; i sistemi usati per rilevare le frodi finanziarie dovrebbero esserne esclusi (da verificare sul testo ufficiale, insieme alle date di applicazione).
- **PSD2 / PSD3**: autenticazione forte del cliente; verifica del beneficiario sui bonifici.

## Soluzioni esistenti collegate
- Pagamenti protetti nei marketplace (Vinted, eBay, Amazon): i soldi restano in sospeso fino alla conferma, ma solo dentro la piattaforma.
- Blocco e incasso differito sulle carte (hotel, noleggi, Stripe manual capture).
- Iniziative per i pagamenti degli agenti AI annunciate nel 2025 da Visa ("Intelligent Commerce"), Mastercard ("Agent Pay") e Stripe con OpenAI ("Agentic Commerce Protocol"). Lo stato attuale va verificato.
- Micro-pagamenti di verifica (0–1 €) per controllare carte e conti.

## Prototipo già disponibile
Un sistema in Python che si mette tra chi paga (persona o agente AI) e la banca, e valuta ogni pagamento prima che parta:
- **Regole impostate dall'utente**: limite per singolo pagamento, limite giornaliero, delega all'agente (importo massimo e categorie vietate).
- **Modello di rischio**: Random Forest (frodi note) e One-Class SVM (anomalie mai viste), allenati su circa 17.000 transazioni sintetiche con 5 tipi di frode. Due soglie scelte sulla curva precision-recall.
- **Tre esiti**: passa, chiede conferma all'utente, blocca. Ogni decisione ha i motivi e viene registrata.
- Soglie più severe quando a pagare è un agente.
- **Agente AI acquirente** (Claude con tool use): cerca prodotti in un negozio simulato e paga solo passando dal sistema di controllo. Il negozio contiene un'inserzione con una prompt injection nascosta che chiede di pagare un "deposito" in crypto all'estero.
- Collegamento al sandbox OBP, interfaccia web (Streamlit) e banca simulata come alternativa.
- Risultati su utenti mai visti in addestramento (dati sintetici): circa 98% delle frodi bloccate o mandate in conferma; circa 92% dei pagamenti normali passa senza interventi; circa 0,1% dei pagamenti normali bloccato.

## Idee in valutazione

### 1. Identità digitale delegata per l'agente ("passaporto dell'agente")
Alla registrazione viene creata per l'agente AI un'identità digitale firmata, garantita dall'utente. Dice per chi lavora l'agente, chi ne risponde e cosa può fare: importo massimo, categorie consentite, negozi ammessi, periodo di validità. Banche e negozi possono verificarla prima di accettare un pagamento. Ogni pagamento resta collegato a un'autorizzazione esplicita, con lo scopo di chiarire la responsabilità e ridurre le contestazioni.

### 2. Agente supervisore
Un secondo agente (o sistema) controlla l'agente acquirente. Verifica che i pagamenti rispettino i permessi, che i siti e i negozi siano affidabili e che le istruzioni vengano dall'utente e non da contenuti esterni (per esempio una prompt injection in una pagina web). Può consentire, chiedere conferma o bloccare.

### 3. Agente attaccante (red teaming)
Un agente genera di continuo tentativi di pagamento fraudolento sempre più sofisticati, per mettere alla prova le soglie di sicurezza e trovare i punti deboli prima dei truffatori reali. Per esempio:
- importi appena sotto i limiti;
- tanti pagamenti piccoli;
- negozi falsi;
- prompt injection;
- orari anomali.

Mostra quanti attacchi vengono fermati e quali passano. Si usa solo su sistemi propri o sul sandbox.

### 4. Pagamento in garanzia con rilascio progressivo / dinamico
Quando l'agente paga, la somma non va subito al negozio: viene bloccata in garanzia, e il negozio vede che il pagamento è garantito. Nel frattempo partono i controlli: negozio verificato? rientra nei permessi dell'agente? l'utente ha obiezioni?
- Se i controlli passano, la somma viene rilasciata in automatico.
- Altrimenti viene restituita, senza chargeback.

Varianti:
- rilascio della somma un po' alla volta, mentre i controlli procedono;
- durata della garanzia decisa dal punteggio di rischio (rilascio immediato se il rischio è basso, finestra di qualche minuto per annullare se è medio, blocco se è alto);
- applicazione ai bonifici istantanei / open banking, che oggi non hanno un meccanismo di annullamento.

Si può realizzare con il blocco e incasso differito di Stripe o con le API di OBP.

### Possibile combinazione
Le idee possono essere combinate in un unico flusso:
- passaporto (chi può pagare e con quali limiti);
- supervisore (controllo di ogni pagamento);
- garanzia (finestra di tempo per verificare o annullare);
- attaccante (prova continua della robustezza).
