# Fraud Red Team — TransHacktion

Hackathon **Hack The Transaction** (Milano, 5 dicembre 2026), team **TransHacktion**.

**Fraud Red Team** is a crash test for fraud systems in the age of AI shopping assistants: an attacker agent probes the payment flow, the simulator measures what gets through, a fix is proposed and a person approves it.

Live demo: https://deploy-vercel-indol-nine.vercel.app

**Result on the demo scenario (synthetic data, offline simulation):** detection 55.9% → 71.4%, simulated loss €2,040 → €924 after the proposed rules.

> Payments are simulated on synthetic data (Stripe test mode / Open Bank Project sandbox, no real money). The fraud engine is rule-based, not an ML model. The AI analyst proposes, the simulator verifies, a person approves.

## What is in this repo

| Folder | What it is |
|---|---|
| `fraud-red-team-engine/` | The red-team engine (attack scenarios, rules, reports, CLI) |
| `payment-guardian/` | The payment guardian (risk model, agent, Stripe + OBP clients) |
| `demo-vercel/` | The online demo (static pages + Python function that runs a real attack) |
| `demo-fraud-red-team-en/` | English console demo and README |
| `design/`, `presentazione-transhacktion/` | Moodboard, mini site, presentation |
| `docs/` | Plan, context and live-demo notes (Italian) |

## My role (Enkida)

- Visual design and interactivity of the demo site and the presentation (`demo-vercel/`, `design/`, `presentazione-transhacktion/`).
- Deployed the demo online and wired the real attack run to the page.
- Contributed to shaping the idea and the overall architecture of the project.

The engine (`fraud-red-team-engine/`) and the payment guardian (`payment-guardian/`) were built mainly by my teammates.

## Team

Built together by the TransHacktion team. Original working repositories:

- https://github.com/LudovicoCapuzzello/Progetto-di-openbank (engine)
- https://github.com/fra-amichetti/Stripe-hackathon (payment guardian)

This repository is a combined snapshot of the team's work, published by Enkida. No secrets are included: copy `.env.example` files and add your own keys.
