"""Test cards: Luhn-valid PANs on fictitious BINs (prefix 99, never issued by a real network).

Single source of truth for card generation, BIN lookup and the issuer simulation,
imported by the simulator, the safety module and the mock checkout.
"""

from __future__ import annotations

import hashlib
import hmac
import random

from pydantic import SecretStr

from fraud_redteam.models import TestCard
from fraud_redteam.safety.testdata import DEFAULT_BINS_PATH, load_test_bins, luhn_valid

# Share of all project test cards the simulated issuer treats as dead (stolen and blocked,
# expired, closed). It is a property of the card, independent of who uses it.
DEAD_CARD_PERCENT = 30


def luhn_check_digit(partial: str) -> str:
    for d in range(10):
        if luhn_valid(partial + str(d)):
            return str(d)
    raise AssertionError("unreachable")


def make_pan(bin6: str, body: int) -> str:
    """16-digit PAN: BIN + 9-digit body + check digit."""
    partial = f"{bin6}{body % 10**9:09d}"
    return partial + luhn_check_digit(partial)


def issuer_live(pan: str) -> bool:
    """Deterministic issuer behaviour for a PAN. Used by the simulated rail and the generator."""
    h = int.from_bytes(hashlib.sha256(f"issuer:{pan}".encode()).digest()[:4], "big")
    return h % 100 >= DEAD_CARD_PERCENT


def fingerprint(pan: str, key: bytes) -> str:
    return hmac.new(key, pan.encode(), hashlib.sha256).hexdigest()[:24]


def bins_for_country(country: str | None, bins_path: str = str(DEFAULT_BINS_PATH)) -> list[str]:
    bins = load_test_bins(bins_path)
    usable = {b: v for b, v in bins.items() if not v.get("blocklisted_example")}
    if country:
        matching = [b for b, v in usable.items() if v["country"] == country]
        if matching:
            return matching
    return sorted(usable)


def make_card(
    ref: str,
    rng: random.Random,
    fp_key: bytes,
    *,
    country: str | None = None,
    bin6: str | None = None,
    live: bool | None = True,
    body: int | None = None,
    bins_path: str = str(DEFAULT_BINS_PATH),
) -> TestCard:
    """Generate one card. live=True/False forces issuer liveness, None leaves it to chance."""
    bins = load_test_bins(bins_path)
    chosen_bin = bin6 or rng.choice(bins_for_country(country, bins_path))
    for _ in range(1000):
        pan = make_pan(chosen_bin, body if body is not None else rng.randrange(10**9))
        if live is None or issuer_live(pan) == live or body is not None:
            break
    info = bins[chosen_bin]
    return TestCard(
        ref=ref,
        pan=SecretStr(pan),
        bin=chosen_bin,
        last4=pan[-4:],
        brand=info["brand"],
        country=info["country"],
        funding=info["funding"],
        exp_month=rng.randint(1, 12),
        exp_year=rng.randint(2027, 2031),
        fingerprint=fingerprint(pan, fp_key),
        issuer_live=issuer_live(pan),
    )


def sequential_cards(prefix: str, rng: random.Random, fp_key: bytes, n: int, bins_path: str = str(DEFAULT_BINS_PATH)) -> list[TestCard]:
    """BIN enumeration: consecutive bodies on one BIN."""
    bin6 = rng.choice(bins_for_country(None, bins_path))
    start = rng.randrange(10**9 - n)
    return [
        make_card(f"{prefix}{i:03d}", rng, fp_key, bin6=bin6, body=start + i, live=None, bins_path=bins_path)
        for i in range(n)
    ]
