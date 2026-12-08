# Fraud Red Team

[![fraud-regression](https://github.com/LudovicoCapuzzello/Progetto-di-openbank/actions/workflows/fraud-regression.yml/badge.svg)](https://github.com/LudovicoCapuzzello/Progetto-di-openbank/actions/workflows/fraud-regression.yml)

**Your fraud system, tested against tomorrow's fraudsters (including the ones that target AI shopping agents) before they show up, and measured in euros: fraud stopped and honest customers you no longer turn away.**

Synthetic fraudsters and synthetic honest customers (people and AI assistants paying for them) send test payments to a rules-based fraud engine. Payments the engine approves are settled for real in sandboxes:

- **cards** → Stripe test mode (PaymentIntents with test PaymentMethods, Radar outcome recorded);
- **bank transfers** → Open Bank Project sandbox (DirectLogin, transaction requests between sandbox accounts, SCA challenge answered).

Every run produces a report: a **protection score**, the euros of fraud that got through next to the euros of honest sales turned away, a fairness table per customer profile, and a map of holes, each with its exact conditions, evidence, impact and a **mandatory countermeasure** (plus the equivalent Stripe Radar rule and Open Bank Project control). Runs are comparable: `compare` shows which holes closed, which are new, and what it cost honest customers.

## Three commands

```powershell
uv sync
uv run fraud-redteam showcase          # offline, fixed seeds, ~15 s: before/after on classic and agentic fraud
uv run fraud-redteam run config/scenarios/live-demo.yaml   # live: Stripe test mode + OBP sandbox (needs .env)
```

`showcase` needs no keys and no network. Reports land in `runs/<run_id>/report.html` (also `.md` and `.json`); the comparison opens in the browser.

## Results (offline, fixed seeds, reproducible with `showcase`)

Real output of `uv run fraud-redteam showcase` on 5 December 2026:

| Scenario | Ruleset | Protection score | Fraud that got through | Honest sales turned away | Detection | False positives | Holes |
|---|---|---:|---:|---:|---:|---:|---|
| Classic fraud (`demo.yaml`, 334 payments, 7 simulated days) | base → hardened | 87.4 → **92.3** | €2,040 → **€924** | €415 → **€415** | 55.9% → 71.4% | 1.0% → 1.0% | 11 closed, 0 new, 9 persistent |
| Agentic commerce (`agentic.yaml`) | agentic → agentic + mandate scope | 85.0 → **96.1** | €2,726 → **€482** | €297 → **€297** | 75.8% → 94.5% | 0.6% → 0.6% | 7 closed, 0 new, 4 persistent |

Same agentic traffic against the other rulesets:

| Ruleset on `agentic.yaml` | Protection score | Fraud that got through | Honest sales turned away | Detection | False positives |
|---|---:|---:|---:|---:|---:|
| Unaware of agents (`fraud_rules_hardened.yaml`) | 62.5 | €11,690 | €297 | 39.1% | 0.6% |
| Naive anti-bot rule (`fraud_rules_agentic_naive.yaml`) | 78.6 | €0 | **€5,677**: every honest AI assistant blocked | 100% | 50.0% |
| Signed mandates (`fraud_rules_agentic.yaml`) | 85.0 | €2,726 | €297 | 75.8% | 0.6% |
| **Signed mandates + mandate scope** (`fraud_rules_agentic_hardened.yaml`) | **96.1** | **€482** | **€297** | **94.5%** | **0.6%** |

The fairness table flags the naive rule on its own: *"benign_ai_shopper blocked 84 times while benign_regular are never blocked"*.

**Live sandbox run** (`live-demo.yaml`, 5 December 2026, run `20261205T111812Z-9b0261`): 51 payments; 10 settled on Stripe test mode (7 succeeded, 3 declined by the test issuer), 8 bank transfers COMPLETED on the OBP sandbox. The OBP merchant account balance went up by exactly €577.73, the sum of the 8 transfers in the run. The report lists every PaymentIntent and OBP transaction request id, with our engine's decision next to the Radar outcome Stripe returned for the same card payment (`authorized`, risk `normal` on these test PaymentMethods).

## The three challenge questions

| Question | What the project does | Evidence |
|---|---|---|
| **Let an AI agent pay while the user stays in control** | The user signs a **mandate** for their agent: per-payment limit, daily cap, allowed sellers. The engine verifies the signature and enforces the scope. | `agentic.yaml`: hijacked, prompt-injected and drifting agents get through the signature-only rules (€2,726) and are stopped once the scope is enforced (€482), with no extra false positives |
| **Stop fraud without blocking honest customers** | Every run measures fraud euros and honest euros together in one protection score; a fairness table shows which customer profile pays for the rules. | Naive bot rule: €0 fraud but €5,677 of honest AI-assistant sales lost; mandate rules: 0.6% false positives |
| **Tell humans from AI agents and treat them differently** | Three signals: declared actor, checkout time, signed mandate. Undeclared bots → 3DS or review; verified agents inside their mandate → no 3DS they could not complete. | `automation` and `agent_mandate` rules in `src/fraud_redteam/mock_checkout/fraud_engine/` |

## Agentic attacks (new)

| Agent | What it does | Caught by |
|---|---|---|
| `agent_prompt_injection` | The user's own assistant (genuine mandate, card, aged account, usual cloud IP) reads a listing with hidden instructions and pays "deposits", under the per-payment limit, to a seller the user never approved | `agent_mandate` with `out_of_scope_score` (seller not in `allowed_merchants`) |
| `agent_mandate_drift` | Genuine mandate, every payment under the per-payment limit, but sellers outside the list and many payments a day above the daily cap | `agent_mandate` with `daily_cap_score` and `out_of_scope_score` |
| `rogue_ai_agent` | Hijacked agent paying above its mandate, or with a forged (inflated) mandate | signature and per-payment limit |
| `checkout_bot` | Automation that declares itself human | `automation` (checkout under 8 s by an undeclared client) |
| `benign_ai_shopper` (honest) | AI assistant buying for its user from a cloud IP in seconds, several times a week, unable to pass 3DS alone | must **not** be blocked: the fairness table checks it |

In the simulation the mandate signature is an HMAC from a simulated agent registry (`src/fraud_redteam/agentic.py`); in production that role belongs to the network and PSP tokens or signed mandates issued when a user enrols an agent.

## Claude as the defensive analyst (`analyze`)

```powershell
uv run fraud-redteam analyze <run_id> [--rounds 2] [--model claude-haiku-5-5] [--no-verify]
```

Claude reads the run's report (holes, metrics, false positives, current rules), explains why each fraud got through, proposes engine rules as structured output, and the simulator **verifies** them by re-running the same scenario offline. If the proposal hurts honest customers, Claude gets the list of its rules that did and revises them. The best round is written to `runs/<run_id>/analyst/proposed_rules.yaml` for a person to review: **the AI proposes, the simulator verifies, a person decides**. Proposed rules are never applied on their own.

Example from 5 December on the classic demo with the base rules (model output can change between runs, which is why every proposal is verified): round 1 cut the loss from €2,040 to €1,123 but sent 15.7% of honest customers to 3DS ("to review"); round 2 kept the €1,123 and brought 3DS back to 3.1%.

The adaptive *attacker* is a bandit algorithm. In our tests Claude Haiku declined to choose moves that maximise approved fraud even in simulation; the experimental `adaptive_llm` agent stops when the model declines, and falls back to the bandit when there is no key or no network.

## Architecture

```
 scenario.yaml ──► orchestrator (discrete-event clock, fixed seed, budgets, kill switch)
                       │
     fraud agents ─────┼───── honest agents (people + AI assistants)
                       ▼
             safety guard (allowlist, test data only, audit log)
                       ▼
        mock checkout + rules engine (YAML rulesets) ──► settlement router
                       │                                   ├─ Stripe test mode (cards)
                       ▼                                   ├─ OBP sandbox (bank transfers)
                SQLite collector                           └─ simulated fallback
                       ▼
   metrics (protection score, € lost, fairness) ─► findings + countermeasures ─► report / compare
                       ▼
             Claude analyst: propose ─► verify in simulation ─► revise
```

Design notes: [docs/ARCHITETTURA.md](docs/ARCHITETTURA.md) (Italian). Test log of 5 December: [RISULTATI_TEST.md](RISULTATI_TEST.md) (Italian).

## How it maps to the judging criteria

| Criterion | What is there | Where to check |
|---|---|---|
| **Completion** | End-to-end prototype: 10 attack types and 6 honest profiles, rules engine, discrete-event orchestrator, HTML/MD/JSON reports, run comparison, Claude analyst with verification, Stripe and OBP rails, one-command showcase, CI. 350 automated tests. | `uv run pytest`, `uv run fraud-redteam showcase` |
| **Business viability** | A buyer (risk teams of PSPs, acquirers, banks, marketplaces) and a problem in money: fraud euros and lost honest sales in one score. | "Business" below |
| **Challenges** | All three questions answered with code, scenarios and numbers, including attacks on AI shopping agents. | Tables above |
| **Usage of tech** | Stripe test mode (PaymentIntents, Radar outcome), Open Bank Project sandbox (DirectLogin, accounts, transaction requests, SCA challenge), Claude API (structured outputs, refusals handled). | `src/fraud_redteam/settlement/`, `src/fraud_redteam/analysis/llm_analyst.py` |
| **Technical excellence** | Deterministic simulation; closed loop simulate → explain → propose → verify → revise; safety enforced in code; hardened OBP login (single attempt, no lockout). | `src/fraud_redteam/safety/`, tests |

## Business

- **Problem.** Fraud rules are tuned by hand and tested in production, on real money and real customers. Agentic commerce makes it worse: rules written for people either block legitimate AI assistants (lost sales) or let hijacked agents and bots through (fraud).
- **Buyers.** Risk teams at PSPs and acquirers, bank fraud teams, merchants and marketplaces that write their own rules (for example on Radar), fraud-tool vendors that need a test bench.
- **Product.** The red team and the analyst run on the customer's test environment against their rulesets: holes, verified rule proposals, a regression gate before every rule change (the CI workflow in this repo is that gate).
- **Revenue.** Subscription per environment or per simulation volume; on-premise licence for banks (data never leaves); one-off "agentic readiness" assessment.
- **Why now.** AI agents that pay are arriving and every merchant will have to decide how to treat them. This lets them try it first, with no risk and no personal data (everything is synthetic).

## Responsible red teaming (enforced in code, `src/fraud_redteam/safety/`)

1. **Authorised targets only**: every HTTP client (including the one to the Claude API) goes through a transport that refuses hosts outside `config/safety.yaml`.
2. **Test data only**: card numbers from a fictitious `99…` BIN table (Luhn-valid), Stripe's published test PaymentMethods, Faker identities on `example.com`; any `*_live_` key stops the program before it starts.
3. **Simulated network**: IPs only from the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24); no proxies, no real fingerprint spoofing.
4. **Budgets and kill switch**: caps on transactions, wall clock and live calls per rail; `fraud-redteam stop`; `--dry-run`; `--offline`.
5. **Audit log** per run (`runs/<run_id>/audit.jsonl`) without card numbers, keys, passwords or tokens.
6. **Every finding has a countermeasure**: a required field of the model.
7. **AI-proposed rules are never applied on their own**: verified in simulation, written apart for human review.
8. **OBP lockout protection**: a refused DirectLogin is never retried; the OBP rail switches off for the run and settles on the simulated rail.

## Commands

| Command | What it does |
|---|---|
| `fraud-redteam showcase [--no-open]` | Offline before/after on the classic and agentic scenarios, summary in the terminal |
| `fraud-redteam run <scenario.yaml> [--rules file] [--offline] [--dry-run]` | Run a scenario and write its report |
| `fraud-redteam compare <run_a> <run_b>` | Holes closed / new / persistent, score and euro deltas |
| `fraud-redteam analyze [run_id] [--rounds N]` | Claude as analyst: explain, propose, verify, revise |
| `fraud-redteam report [run_id]` | Rebuild a run's report |
| `fraud-redteam stop [run_id]` | Kill switch |
| `fraud-redteam serve [--stripe] [--obp]` | Mock checkout on http://127.0.0.1:8000 |
| `fraud-redteam stripe-check` / `obp-check` / `obp-setup` | Sandbox connection checks and OBP account setup |
| `fraud-redteam agents` | List agent types |

All commands run with `uv run` (uv installs Python 3.12). Scenarios: `config/scenarios/` (`demo`, `agentic`, `adaptive`, `live-demo`, `smoke`).

## Configuration (`.env`, never committed)

| Variable | Use |
|---|---|
| `STRIPE_SECRET_KEY` | Stripe **test** key (`sk_test_…`); a live key stops the program |
| `OBP_BASE_URL`, `OBP_CONSUMER_KEY`, `OBP_USERNAME`, `OBP_PASSWORD` | OBP sandbox user (`uv run python scripts/set_obp_credentials.py`, hidden input). DirectLogin cannot carry commas or double quotes in the password |
| `OBP_PAYER_ACCOUNTS`, `OBP_MERCHANT_ACCOUNT` | Optional sandbox accounts, `BANK_ID/ACCOUNT_ID` (`obp-setup` creates them) |
| `ANTHROPIC_API_KEY` | For `analyze` (`uv run python scripts/set_anthropic_key.py`, hidden input) |

## Honest limits

- Simulated data and a rules-based target: an early prototype, not a production fraud system.
- **Low-and-slow** stays open even with the hardened rules: each identity looks like a normal customer; catching it needs linking entities (graph analysis, on the roadmap).
- Agentic signals in the simulation are clean; real checkout timings and client declarations are noisier.
- The protection score's 10% 3DS abandonment is an assumption to tune per merchant, not a measurement.
- Radar rules in the reports use merchant-set metadata (`::key::`); custom Radar rules need Radar for Fraud Teams, and we did not verify velocity attributes in Stripe test mode. OBP consents with a seller allowlist are marked "to be verified"; counterparty limits are an existing OBP feature.

## Roadmap

1. Graph analysis for low-and-slow rings.
2. `harden` / `loop`: apply countermeasures automatically round after round, with a holdout of never-seen attack families.
3. Adapters for real fraud engines (Radar rules in test mode, bank engines), so the same attacks score two engines side by side.
4. Calibrate honest profiles on the customer's aggregated data.
