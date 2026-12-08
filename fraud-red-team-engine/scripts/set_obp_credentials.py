"""Ask for the Open Bank Project sandbox credentials and store them in .env.

Run it yourself:  uv run python scripts/set_obp_credentials.py
The password is read without echo and never printed.
"""

from __future__ import annotations

import getpass
from pathlib import Path

ENV = Path(__file__).resolve().parent.parent / ".env"


def set_values(values: dict[str, str]) -> None:
    lines = ENV.read_text(encoding="utf-8").splitlines() if ENV.exists() else []
    seen: set[str] = set()
    out = []
    for line in lines:
        key = line.split("=", 1)[0].strip()
        if key in values:
            out.append(f"{key}={values[key]}")
            seen.add(key)
        else:
            out.append(line)
    out += [f"{k}={v}" for k, v in values.items() if k not in seen]
    ENV.write_text("\n".join(out) + "\n", encoding="utf-8")


def main() -> None:
    username = input("OBP sandbox username: ").strip()
    password = getpass.getpass("OBP sandbox password (hidden): ").strip()
    if not username or not password:
        raise SystemExit("nothing saved: username and password are both required")
    set_values({"OBP_USERNAME": username, "OBP_PASSWORD": password})
    print(f"saved in {ENV}")


if __name__ == "__main__":
    main()
