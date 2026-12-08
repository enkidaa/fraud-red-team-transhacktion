# Fraud Red Team: live demo console (English)

A web console for the live demo. It runs on top of the repository
https://github.com/LudovicoCapuzzello/Progetto-di-openbank (main, commit 9bcd727 or later).

This is the English, in-style version of the console from `demo-fraud-red-team.zip`. Same structure and same code, with the texts translated, the colours moved to the site's violet family, and a few figures fixed (see "What changed").

## Start

1. Put the `console/` folder inside the repository folder (next to `config/` and `src/`).
2. From the repository folder:

```bash
UV_PROJECT_ENVIRONMENT="$HOME/.venvs/redteam" uv run python console/server.py
```

3. It opens http://127.0.0.1:8600 by itself. If the port is busy, a console is already running: open the address.

## What is there

- `/`: the demo, one full screen per step (attacks, console, architecture, project, results, business).
- `/completa`: the detailed view, with the payment flow map, the ledger and the before/after comparison.
- **Launch attack** runs a real run of the repository. With the “Stripe + OBP live” switch off it runs offline (the safe way on stage). With test keys in `.env`, approved payments are settled on Stripe test mode and the OBP sandbox. No real money.

## On stage

1. Attacks page: press “After the fixes” (47% → 83% of fraud stopped).
2. Console: “Base rules” + Launch attack, then “With fixes” + Launch attack, then “AI assistants”.
3. Scroll: architecture, project, results, business.

## What changed from the zip

- All texts are in English (both pages and the server messages).
- Palette: the red and teal accents are now the violet family. Meaning is also carried by words and underlines, not by colour alone.
- **Fixed: “47% → 81%”** is now **47% → 83%**. The total comes from the four real runs (classic and agentic scenarios, standard vs fixed rules), weighted by the number of fraud payments. The euro totals (€13,730 → €1,406) were already correct.
- **Fixed: “Card testing” before the fixes** was 66%. The real value is **76%** (the 66% belongs to the “card drained in minutes” attack).
- **Reworded: “fraud system trained by the Red Team”** is now “with the fixes applied”. The fraud system is made of rules, it is not a trained model.
- The attacks page now says that the totals combine both test scenarios.
- “15 s to re-run every test” is now “5 s” (measured).

## Known limits

- The attack-page figures are still typed in the page. They match the real runs of 5 December 2026 with the current rules; if the rules or scenarios change, they must be updated (`A` and `TOT` in `simple.html`).
- Fonts load from Google Fonts; offline the page falls back to system fonts.
- The `.env` file with keys is not included: everyone uses their own.
