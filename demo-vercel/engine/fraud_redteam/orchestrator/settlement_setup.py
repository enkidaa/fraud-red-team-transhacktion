"""Builds the SettlementRouter for a run: Stripe test mode, OBP sandbox, simulated fallback.

A rail that cannot be built (missing env var, module not available, wrong key prefix)
never crashes the run: it is reported and settlement falls back to the simulated rail.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Callable

import httpx

from fraud_redteam.models import SettlementConfig
from fraud_redteam.safety.allowlist import SafetyConfig, build_client
from fraud_redteam.safety.audit import redact
from fraud_redteam.settlement.base import SettlementRail, SettlementRouter

log = logging.getLogger(__name__)

STRIPE_BASE_URL = "https://api.stripe.com:443"
DEFAULT_OBP_BASE_URL = "https://apisandbox.openbankproject.com"
STRIPE_KEY_PREFIXES = ("sk_test_", "rk_test_")


def obp_base_url() -> str:
    return os.environ.get("OBP_BASE_URL") or DEFAULT_OBP_BASE_URL


def stripe_secret_key() -> str:
    from fraud_redteam.safety.preflight import require_test_key

    return require_test_key("STRIPE_SECRET_KEY", os.environ.get("STRIPE_SECRET_KEY"), STRIPE_KEY_PREFIXES)


def _build_stripe(cfg: SafetyConfig, clients: list[httpx.AsyncClient]) -> SettlementRail:
    from fraud_redteam.settlement.stripe_rail import StripeRail

    key = stripe_secret_key()
    client = build_client(cfg, "stripe", base_url=STRIPE_BASE_URL)
    clients.append(client)
    return StripeRail(client, key)


def _build_obp(cfg: SafetyConfig, clients: list[httpx.AsyncClient]) -> SettlementRail:
    from fraud_redteam.settlement.obp_rail import OBPRail, OBPSettings

    settings = OBPSettings.from_env()
    base_url = getattr(settings, "base_url", None) or obp_base_url()
    client = build_client(cfg, "obp", base_url=base_url)
    clients.append(client)
    return OBPRail(client, settings)


def build_settlement(
    cfg: SafetyConfig,
    settlement: SettlementConfig,
    *,
    on_live_call: Callable[[], None] | None = None,
    warn: Callable[[str], None] | None = None,
) -> tuple[SettlementRouter, list[httpx.AsyncClient]]:
    """Router plus the HTTP clients it uses (the caller closes them)."""
    clients: list[httpx.AsyncClient] = []
    card_rail: SettlementRail | None = None
    bank_rail: SettlementRail | None = None

    def _warn(msg: str) -> None:
        msg = redact(msg)
        log.warning(msg)
        if warn is not None:
            warn(msg)

    if settlement.stripe.enabled:
        try:
            card_rail = _build_stripe(cfg, clients)
        except Exception as exc:  # noqa: BLE001 - fall back to simulated settlement
            _warn(f"Stripe rail disabled, using simulated card settlement: {type(exc).__name__}: {exc}")
    if settlement.obp.enabled:
        try:
            bank_rail = _build_obp(cfg, clients)
        except Exception as exc:  # noqa: BLE001
            _warn(f"OBP rail disabled, using simulated bank settlement: {type(exc).__name__}: {exc}")

    router = SettlementRouter(
        card_rail,
        bank_rail,
        max_live_card=settlement.stripe.max_live_calls if card_rail else 0,
        max_live_bank=settlement.obp.max_live_calls if bank_rail else 0,
        on_live_call=on_live_call,
        on_rail_unavailable=lambda rail, reason: _warn(
            f"{rail} rail switched off for the rest of the run, using simulated settlement: {reason}"
        ),
    )
    return router, clients
