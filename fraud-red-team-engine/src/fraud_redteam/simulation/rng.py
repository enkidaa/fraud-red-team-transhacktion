"""Deterministic random streams. Never use Python's hash() or the global random module."""

from __future__ import annotations

import hashlib
import random


def stable_int(*parts: object) -> int:
    digest = hashlib.sha256(":".join(str(p) for p in parts).encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big")


def substream(seed: int, *parts: object) -> random.Random:
    """Independent RNG for (seed, agent_id, purpose); purposes: resources, behaviour, 3ds."""
    return random.Random(stable_int(seed, *parts))


def rng_hex(rng: random.Random, n_chars: int = 16) -> str:
    return f"{rng.getrandbits(n_chars * 4):0{n_chars}x}"
