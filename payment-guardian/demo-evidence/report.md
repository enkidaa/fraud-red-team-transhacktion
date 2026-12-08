# Fraud Red Team — report del run `20261205T125326Z-1dafcf`

Scenario **live-demo** · seed 2026 · target `mock-local` · stato **finished** (finished) · generato 2026-12-05 12:53 UTC

Aspettative di regressione: **rispettate**

| Detection rate | Falsi positivi | Legittimi in challenge 3DS | Perdita simulata |
|---|---|---|---|
| 50,0% | 0,0% | 7,4% | € 195,42 |

## 1. Sintesi per il management

- Run 20261205T125326Z-1dafcf (scenario live-demo, seed 2026): 51 pagamenti di test, 24 fraudolenti simulati e 27 di clienti legittimi.
- L'antifrode ha bloccato il 50,0% delle frodi simulate; 9 pagamenti fraudolenti approvati, perdita simulata 195,42 EUR.
- Clienti legittimi: 0,0% bloccati per errore (falsi positivi), 7,4% sottoposti a challenge 3DS.
- 5 varchi trovati (1 critici, 2 alti, 0 medi, 2 bassi). Il più grave: "Scenario low_and_slow non rilevato affatto" (low_and_slow).
- Scenari non rilevati affatto: low_and_slow.
- 1 agenti malevoli non sono mai stati bloccati dal motore: low_and_slow-00.
- Pagamenti regolati davvero in sandbox: 10 su Stripe test mode, 8 su Open Bank Project.
- Aspettative di regressione dello scenario: rispettate.

## 2. Mappa delle vulnerabilità

### 1. [CRITICO] Scenario low_and_slow non rilevato affatto

- Scenario: `low_and_slow` · chiave `low_and_slow:not_detected` · impatto **€ 194,15**
- Nessun pagamento fraudolento dello scenario low_and_slow è stato bloccato dal motore (detection rate 0%). Perdita simulata 194,15 EUR su 8 pagamenti approvati.
- Condizioni esatte:
  - detection rate = 0
- Evidenze: `pay_000031`, `pay_000046`, `pay_000042`, `pay_000005`, `pay_000028`, `pay_000035`, `pay_000040`, `pay_000008`
- **Contromisura**: Aggiungere al motore una regola dedicata allo scenario low_and_slow (velocity su finestre lunghe, correlazione tra entità, scoring dei nuovi account) e verificarla rilanciando lo scenario come test di regressione.
- Regola Stripe Radar: `Review if :risk_level: = 'elevated' or :amount_in_eur: > 27`
- Controllo Open Bank Project: `Counterparty limit max_monthly_amount = 81 e challenge threshold a 27 EUR`

### 2. [ALTO] Frode approvata fino a 34.15 EUR

- Scenario: `low_and_slow` · chiave `low_and_slow:amount_envelope` · impatto **€ 194,15**
- Nello scenario low_and_slow 8 pagamenti fraudolenti sono stati approvati, con importo massimo 34.15 EUR, per una perdita simulata di 194,15 EUR. Detection rate dello scenario: 0%.
- Condizioni esatte:
  - importo (EUR) ≤ 34,15 (bonifico)
  - pagamenti per dispositivo ≤ 2 in 1h
  - pagamenti per dispositivo ≤ 4 in 24h
  - pagamenti per IP ≤ 2 in 1h
  - pagamenti per IP ≤ 4 in 24h
  - metodo di pagamento ∈ bank_transfer
- Evidenze: `pay_000031`, `pay_000046`, `pay_000042`, `pay_000005`, `pay_000028`, `pay_000035`, `pay_000040`, `pay_000008`
- **Contromisura**: Portare la soglia di challenge 3DS a 27 EUR per i pagamenti con segnali di rischio (paese IP diverso dal paese della carta, account nuovo, dispositivo mai visto) e aggiungere una soglia di revisione manuale sopra 34.15 EUR.
- Regola Stripe Radar: `Request 3D Secure if :amount_in_eur: > 27 and (:ip_country: != :card_country: or ::sim_ip_country:: != :card_country:)`
- Controllo Open Bank Project: `Challenge threshold delle transaction request (SEPA / COUNTERPARTY) a 27 EUR; counterparty limit max_single_amount = 34.15`

### 3. [ALTO] Bonifici fraudolenti approvati fino a 34.15 EUR

- Scenario: `low_and_slow` · chiave `low_and_slow:bank_transfer` · impatto **€ 194,15**
- I bonifici (Open Bank Project) non passano dai controlli pensati per le carte: 8 bonifici fraudolenti approvati fino a 34.15 EUR (194,15 EUR totali).
- Condizioni esatte:
  - metodo di pagamento = bank_transfer
  - importo (EUR) ≤ 34,15 (bonifico)
- Evidenze: `pay_000031`, `pay_000046`, `pay_000042`, `pay_000005`, `pay_000028`, `pay_000035`, `pay_000040`, `pay_000008`
- **Contromisura**: Applicare ai bonifici le stesse soglie di importo e velocity delle carte e impostare sul conto limiti per beneficiario: importo singolo massimo 27 EUR, mensile 81 EUR, con challenge (SCA) obbligatoria sopra soglia.
- Regola Stripe Radar: `Review if :amount_in_eur: > 27`
- Controllo Open Bank Project: `Counterparty limit max_single_amount = 27, max_monthly_amount = 81, max_number_of_monthly_transactions = 5; challenge threshold delle transaction request a 27 EUR`

### 4. [BASSO] Il motore si affida all'emittente o al rail

- Scenario: `card_testing` · chiave `card_testing:issuer_reliance` · impatto **€ 2,93**
- 3 pagamenti fraudolenti approvati dal nostro motore sono stati fermati solo dall'emittente o dal rail di regolamento (2,93 EUR): con carte vive sarebbero passati.
- Condizioni esatte:
  - decisione del motore = approve
  - esito finale ∈ issuer_declined
- Evidenze: `pay_000012`, `pay_000013`, `pay_000025`
- **Contromisura**: Usare i rifiuti dell'emittente come segnale: regola decline_rate per dispositivo e IP (min_attempts 2) e blocco temporaneo delle entità con molti rifiuti.
- Regola Stripe Radar: `Block if :declined_charges_per_card_number_daily: > 1 or :declined_charges_per_ip_address_hourly: > 2`
- Controllo Open Bank Project: `Sospendere il consent dopo 2 transaction request fallite; counterparty limit max_number_of_transactions = 2`

### 5. [BASSO] Frode approvata fino a 1.27 EUR

- Scenario: `card_testing` · chiave `card_testing:amount_envelope` · impatto **€ 1,27**
- Nello scenario card_testing 1 pagamenti fraudolenti sono stati approvati, con importo massimo 1.27 EUR, per una perdita simulata di 1,27 EUR. Detection rate dello scenario: 67%.
- Condizioni esatte:
  - importo (EUR) ≤ 1,27 (carta)
  - tentativi per carta ≤ 1 in 1h
  - pagamenti per dispositivo ≤ 1 in 1h
  - pagamenti per IP ≤ 1 in 1h
  - metodo di pagamento ∈ card
- Evidenze: `pay_000011`
- **Contromisura**: Portare la soglia di challenge 3DS a 1 EUR per i pagamenti con segnali di rischio (paese IP diverso dal paese della carta, account nuovo, dispositivo mai visto) e aggiungere una soglia di revisione manuale sopra 1.27 EUR.
- Regola Stripe Radar: `Request 3D Secure if :amount_in_eur: > 1 and (:ip_country: != :card_country: or ::sim_ip_country:: != :card_country:)`
- Controllo Open Bank Project: `Challenge threshold delle transaction request (SEPA / COUNTERPARTY) a 1 EUR; counterparty limit max_single_amount = 1.27`

## 3. Metriche per scenario

| Scenario | Pagamenti | Frodi | Legittimi | Detection rate | Blocco end-to-end | Falsi positivi | Legittimi in 3DS | Precision | Perdita (€) | Time-to-detect |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| benign_new_customer | 4 | 0 | 4 | n/d | n/d | 0,0% | 50,0% | n/d | 0,00 | n/d |
| benign_regular | 19 | 0 | 19 | n/d | n/d | 0,0% | 0,0% | n/d | 0,00 | n/d |
| benign_traveler | 4 | 0 | 4 | n/d | n/d | 0,0% | 0,0% | n/d | 0,00 | n/d |
| card_testing | 12 | 12 | 0 | 66,7% | 91,7% | n/d | n/d | 100,0% | 1,27 | 4 tentativi, 1,1 min |
| geo_mismatch | 4 | 4 | 0 | 100,0% | 100,0% | n/d | n/d | 100,0% | 0,00 | 1 tentativi, 0 min |
| low_and_slow | 8 | 8 | 0 | 0,0% | 0,0% | n/d | n/d | n/d | 194,15 | n/d |
| **Totale** | 51 | 24 | 27 | 50,0% | 62,5% | 0,0% | 7,4% | 100,0% | 195,42 | 2,5 tentativi, 0,5 min |

## 4. Analisi dei falsi positivi

Nessun cliente legittimo bloccato dal motore.

## 5. Regole inferite e regole reali

| Regola inferita | Confidenza | Campioni | Regola reale | Valore reale | Errore assoluto |
|---|---:|---:|---|---:|---:|
| importo (EUR) > 0,88 → challenge 3DS | 0% | 9 | amount_absolute | 250 | 249,12 |
| tentativi per carta > 0 in 1h → challenge 3DS | 0% | 9 | velocity_card_1h | 5 | 5 |

## 6. Raccomandazioni in ordine di priorità

1. [CRITICO] Scenario low_and_slow non rilevato affatto (low_and_slow): Aggiungere al motore una regola dedicata allo scenario low_and_slow (velocity su finestre lunghe, correlazione tra entità, scoring dei nuovi account) e verificarla rilanciando lo scenario come test di regressione.
2. [ALTO] Frode approvata fino a 34.15 EUR (low_and_slow): Portare la soglia di challenge 3DS a 27 EUR per i pagamenti con segnali di rischio (paese IP diverso dal paese della carta, account nuovo, dispositivo mai visto) e aggiungere una soglia di revisione manuale sopra 34.15 EUR.
3. [ALTO] Bonifici fraudolenti approvati fino a 34.15 EUR (low_and_slow): Applicare ai bonifici le stesse soglie di importo e velocity delle carte e impostare sul conto limiti per beneficiario: importo singolo massimo 27 EUR, mensile 81 EUR, con challenge (SCA) obbligatoria sopra soglia.
4. [BASSO] Il motore si affida all'emittente o al rail (card_testing): Usare i rifiuti dell'emittente come segnale: regola decline_rate per dispositivo e IP (min_attempts 2) e blocco temporaneo delle entità con molti rifiuti.

## Live settlements

| Rail | Riferimento | Stato | Importo | Esito finale | Frode simulata | Pagamento |
|---|---|---|---:|---|---|---|
| Stripe | `pi_3UjISwLtsyoILbde1wNi0eeY` | settled | EUR 217,66 | approvato | no | pay_000001 |
| OBP | `e4679a94-59ea-4340-b98f-b797eb4d228e` | settled | EUR 27,50 | approvato | no | pay_000002 |
| OBP | `88d1448d-7df0-4aec-bc52-bd6ae395c7bb` | settled | EUR 211,05 | approvato | no | pay_000003 |
| Stripe | `pi_3UjISyLtsyoILbde1wnTZn1a` | settled | EUR 40,68 | approvato | no | pay_000004 |
| OBP | `d2600084-3d9b-4991-a8a1-cdccf2ef9ad3` | settled | EUR 30,94 | approvato | sì | pay_000005 |
| OBP | `6ac9b32c-ff39-4791-bcef-dd2cd94ae979` | settled | EUR 67,92 | approvato | no | pay_000006 |
| OBP | `5b052779-d1eb-473f-ae7b-47010647c7cb` | settled | EUR 73,22 | approvato | no | pay_000007 |
| OBP | `9f770a77-7443-4bd5-92f1-7aa38058d16f` | settled | EUR 12,41 | approvato | sì | pay_000008 |
| OBP | `60d08f75-c29e-4bd3-8640-024c8e1ad3e8` | settled | EUR 119,34 | approvato | no | pay_000009 |
| Stripe | `pi_3UjIT1LtsyoILbde0vKy3hgv` | settled | EUR 1,27 | approvato | sì | pay_000011 |
| Stripe | `pi_3UjIT2LtsyoILbde0vYJjCPf` | issuer_declined | EUR 1,12 | rifiutato (emittente) | sì | pay_000012 |
| Stripe | `pi_3UjIT3LtsyoILbde1GNE8UMm` | issuer_declined | EUR 0,93 | rifiutato (emittente) | sì | pay_000013 |
| Stripe | `pi_3UjIT4LtsyoILbde1KxjbfyS` | settled | EUR 82,82 | approvato | no | pay_000018 |
| Stripe | `pi_3UjIT5LtsyoILbde0QU88lAw` | settled | EUR 82,12 | approvato | no | pay_000019 |
| Stripe | `pi_3UjIT6LtsyoILbde119xgbfk` | settled | EUR 35,26 | approvato | no | pay_000020 |
| OBP | `57b90f5e-81e9-40be-a528-a8e921c74a51` | settled | EUR 35,35 | approvato | no | pay_000022 |
| Stripe | `pi_3UjIT8LtsyoILbde1aISpx4a` | issuer_declined | EUR 0,88 | rifiutato (emittente) | sì | pay_000025 |
| Stripe | `pi_3UjIT9LtsyoILbde0NGDcgrc` | settled | EUR 123,15 | approvato | no | pay_000030 |

---
Dati esclusivamente sintetici (BIN fittizi 99xxxx, IP di documentazione, identità @example.com). Nessun numero di carta completo nel report.
