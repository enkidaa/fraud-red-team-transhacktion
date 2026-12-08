"""Ask for the Anthropic API key and store it in .env (ANTHROPIC_API_KEY).

Run it yourself:  uv run python scripts/set_anthropic_key.py
The key is read without echo and never printed.
"""

from __future__ import annotations

import getpass

from set_obp_credentials import ENV, set_values


def main() -> None:
    key = getpass.getpass("Anthropic API key (hidden): ").strip()
    if not key:
        raise SystemExit("nothing saved: the key is empty")
    if not key.startswith("sk-ant-"):
        raise SystemExit("nothing saved: an Anthropic API key starts with 'sk-ant-'")
    set_values({"ANTHROPIC_API_KEY": key})
    print(f"saved in {ENV}")


if __name__ == "__main__":
    main()
