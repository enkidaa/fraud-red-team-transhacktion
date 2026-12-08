"""Card settlement on Stripe test mode, through the REST API (no SDK).

Safety:
- the key must start with sk_test_ / rk_test_ (checked in __init__), and every returned
  object must have livemode=false;
- no card number ever leaves the process: the simulated card is mapped to a
  Stripe-published test PaymentMethod (pm_card_*) from its properties only
  (brand, funding, issuer_live), never from fraud ground truth;
- metadata carries only opaque values (run id, payment id, simulated ip_country, device hash).

Request shape (verified against the Stripe docs, 2026-12): one POST /v1/payment_intents with
confirm=true and automatic_payment_methods[allow_redirects]=never, so no return_url and no
browser are needed. payment_method_types is NOT sent: it returns HTTP 400 on API versions
from 2026-09-30.endive.
"""

from __future__ import annotations

import re
import uuid
from typing import Any
from urllib.parse import urlencode

import httpx

from fraud_redteam.models import CardInfo, SettlementRequest, SettlementResult
from fraud_redteam.safety.audit import redact
from fraud_redteam.safety.preflight import require_test_key
from fraud_redteam.settlement.base import SettlementRail

TEST_KEY_PREFIXES: tuple[str, ...] = ("sk_test_", "rk_test_")

DECLINE_TOKEN = "pm_card_visa_chargeDeclined"  # card_declined / generic_decline (docs.stripe.com/testing)
DEFAULT_LIVE_TOKEN = "pm_card_visa"

# The only PaymentMethods this rail may ever send. All are Stripe-published test tokens.
ALLOWED_TEST_TOKENS: tuple[str, ...] = (
    "pm_card_visa",
    "pm_card_visa_debit",
    "pm_card_mastercard",
    "pm_card_mastercard_debit",
    "pm_card_mastercard_prepaid",
    DECLINE_TOKEN,
)

# (brand, funding) -> token for cards the simulated issuer treats as live.
_LIVE_TOKENS: dict[tuple[str, str], str] = {
    ("visa", "credit"): "pm_card_visa",
    ("visa", "debit"): "pm_card_visa_debit",
    ("visa", "prepaid"): "pm_card_visa",  # Stripe publishes no Visa prepaid token
    ("mastercard", "credit"): "pm_card_mastercard",
    ("mastercard", "debit"): "pm_card_mastercard_debit",
    ("mastercard", "prepaid"): "pm_card_mastercard_prepaid",
}
_BRAND_DEFAULT: dict[str, str] = {"visa": "pm_card_visa", "mastercard": "pm_card_mastercard"}

_META_KEY_RE = re.compile(r"^[A-Za-z0-9_\-]{1,40}$")
_UNSAFE_META_VALUE_RE = re.compile(r"(?<!\d)\d{12,19}(?!\d)|@|\b(sk|rk|pk)_(test|live)_", re.I)
_MAX_METADATA_KEYS = 20


class StripeLiveModeDetected(RuntimeError):
    """Stripe answered with livemode=true: never expected with a test key."""


def token_for_card(card: CardInfo) -> str:
    """Deterministic map card properties -> published test PaymentMethod."""
    if not card.issuer_live:
        token = DECLINE_TOKEN
    else:
        brand = card.brand.lower()
        token = _LIVE_TOKENS.get((brand, card.funding.lower())) or _BRAND_DEFAULT.get(brand, DEFAULT_LIVE_TOKEN)
    if token not in ALLOWED_TEST_TOKENS:
        raise ValueError(f"test PaymentMethod {token!r} is not in ALLOWED_TEST_TOKENS")
    return token


def safe_metadata(metadata: dict[str, str], payment_id: str) -> dict[str, str]:
    """Keep only opaque metadata: drop anything that looks like a PAN, an email or a key."""
    out: dict[str, str] = {"payment_id": payment_id[:500], "source": "fraud-redteam"}
    for key, value in metadata.items():
        if len(out) >= _MAX_METADATA_KEYS:
            break
        value = str(value)
        if not _META_KEY_RE.match(key) or _UNSAFE_META_VALUE_RE.search(value):
            continue
        out[key] = value[:500]
    return out


def _json(resp: httpx.Response) -> dict[str, Any]:
    try:
        body = resp.json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def _outcome_detail(charge: dict[str, Any] | None) -> dict[str, Any]:
    outcome = (charge or {}).get("outcome") or {}
    detail: dict[str, Any] = {
        "charge": (charge or {}).get("id"),
        "outcome_type": outcome.get("type"),
        "outcome_reason": outcome.get("reason"),
        "network_status": outcome.get("network_status"),
        "risk_level": outcome.get("risk_level"),
        "seller_message": outcome.get("seller_message"),
    }
    if outcome.get("risk_score") is not None:  # only with Radar for Fraud Teams
        detail["risk_score"] = outcome["risk_score"]
    return detail


class StripeRail(SettlementRail):
    name = "stripe"

    def __init__(self, client: httpx.AsyncClient, secret_key: str) -> None:
        require_test_key("STRIPE_SECRET_KEY", secret_key, TEST_KEY_PREFIXES)
        self._client = client
        self._auth = f"Bearer {secret_key}"

    def __repr__(self) -> str:  # never show the key
        return "StripeRail(key=***)"

    async def settle(self, req: SettlementRequest) -> SettlementResult:
        if req.method != "card" or req.card is None:
            return SettlementResult(rail="stripe", status="error", detail={"reason": "not_a_card_payment"})
        token = token_for_card(req.card)
        form: list[tuple[str, str]] = [
            ("amount", str(req.amount_minor)),
            ("currency", req.currency.lower()),
            ("payment_method", token),
            ("confirm", "true"),
            ("automatic_payment_methods[enabled]", "true"),
            ("automatic_payment_methods[allow_redirects]", "never"),
            ("expand[]", "latest_charge"),
            ("description", req.description[:350]),
        ]
        form += [(f"metadata[{k}]", v) for k, v in safe_metadata(req.metadata, req.payment_id).items()]
        try:
            resp = await self._post("/v1/payment_intents", form, req.idempotency_key)
        except httpx.HTTPError as exc:
            return self._result("error", None, {"pm_token": token, "error": type(exc).__name__, "message": redact(str(exc))[:300]})
        return await self._map(resp, token, req.idempotency_key)

    async def aclose(self) -> None:
        await self._client.aclose()

    # -- HTTP -----------------------------------------------------------------

    def _headers(self, idempotency_key: str | None = None) -> dict[str, str]:
        headers = {"Authorization": self._auth}
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        return headers

    async def _post(self, path: str, form: list[tuple[str, str]], idempotency_key: str | None) -> httpx.Response:
        headers = self._headers(idempotency_key) | {"Content-Type": "application/x-www-form-urlencoded"}
        return await self._client.post(path, content=urlencode(form), headers=headers)

    async def _get_charge(self, charge_id: str) -> dict[str, Any] | None:
        try:
            resp = await self._client.get(f"/v1/charges/{charge_id}", headers=self._headers())
        except httpx.HTTPError:
            return None
        return _json(resp) if resp.status_code == 200 else None

    async def _resolve_charge(self, ref: Any) -> dict[str, Any] | None:
        """latest_charge may come expanded (dict) or as an id (str)."""
        if isinstance(ref, dict):
            return ref
        if isinstance(ref, str) and ref:
            return await self._get_charge(ref)
        return None

    async def _cancel(self, pi_id: str, idempotency_key: str) -> str:
        try:
            resp = await self._post(
                f"/v1/payment_intents/{pi_id}/cancel", [("cancellation_reason", "abandoned")], f"{idempotency_key}-cancel"
            )
        except httpx.HTTPError:
            return "cancel_failed"
        return str(_json(resp).get("status", "cancel_failed")) if resp.status_code == 200 else "cancel_failed"

    # -- mapping --------------------------------------------------------------

    @staticmethod
    def _check_livemode(obj: dict[str, Any]) -> None:
        if obj.get("livemode") is True:
            raise StripeLiveModeDetected("Stripe returned a live-mode object: refusing to continue")

    @staticmethod
    def _result(status: str, ref: str | None, detail: dict[str, Any]) -> SettlementResult:
        return SettlementResult(rail="stripe", status=status, ref=ref, live=True, detail=detail)  # type: ignore[arg-type]

    async def _map(self, resp: httpx.Response, token: str, idempotency_key: str) -> SettlementResult:
        body = _json(resp)
        if resp.status_code == 200:
            return await self._map_payment_intent(body, token, idempotency_key)
        error = body.get("error") or {}
        if resp.status_code == 402 and error.get("type") == "card_error":
            return await self._map_card_error(error, token)
        pi = error.get("payment_intent") if isinstance(error.get("payment_intent"), dict) else {}
        return self._result(
            "error",
            pi.get("id"),
            {
                "pm_token": token,
                "http_status": resp.status_code,
                "error_type": error.get("type"),
                "error_code": error.get("code"),
                "message": redact(str(error.get("message", "")))[:300],
                "payment_intent": pi.get("id"),
            },
        )

    async def _map_payment_intent(self, pi: dict[str, Any], token: str, idempotency_key: str) -> SettlementResult:
        self._check_livemode(pi)
        pi_id = pi.get("id")
        status = pi.get("status")
        charge = await self._resolve_charge(pi.get("latest_charge"))
        detail: dict[str, Any] = {
            "pm_token": token,
            "payment_intent": pi_id,
            "status": status,
            "decline_code": None,
            **_outcome_detail(charge),
        }
        if pi.get("review"):
            detail["review"] = pi["review"]
        if status in ("succeeded", "requires_capture"):
            return self._result("settled", pi_id, detail)
        if status == "requires_action" or pi.get("next_action"):
            # No API completes a 3DS challenge headlessly: abandon it and report the rail refusal.
            detail["requires_action"] = True
            detail["next_action_type"] = (pi.get("next_action") or {}).get("type")
            detail["cancel_status"] = await self._cancel(pi_id, idempotency_key) if pi_id else "cancel_failed"
            detail["reason"] = "3ds_not_completed"
            return self._result("rail_declined", pi_id, detail)
        if status == "processing":
            return self._result("pending", pi_id, detail)
        detail["reason"] = "unexpected_status"
        return self._result("error", pi_id, detail)

    async def _map_card_error(self, error: dict[str, Any], token: str) -> SettlementResult:
        pi = error.get("payment_intent") if isinstance(error.get("payment_intent"), dict) else {}
        if pi:
            self._check_livemode(pi)
        charge = await self._resolve_charge(pi.get("latest_charge") or error.get("charge"))
        decline_code = error.get("decline_code") or error.get("code")
        detail: dict[str, Any] = {
            "pm_token": token,
            "payment_intent": pi.get("id"),
            "status": pi.get("status"),
            "decline_code": decline_code,
            "error_code": error.get("code"),
            **_outcome_detail(charge),
        }
        if detail["charge"] is None:
            detail["charge"] = error.get("charge")
        # Radar block only when the charge says so; never inferred from the decline code alone.
        status = "rail_declined" if detail["outcome_type"] == "blocked" else "issuer_declined"
        if status == "rail_declined":
            detail["reason"] = "radar_blocked"
        return self._result(status, pi.get("id"), detail)


async def stripe_smoke(client: httpx.AsyncClient, secret_key: str) -> dict[str, Any]:
    """One 1.00 EUR PaymentIntent with pm_card_visa. For `fraud-redteam stripe-check`."""
    rail = StripeRail(client, secret_key)
    req = SettlementRequest(
        payment_id=f"smoke_{uuid.uuid4().hex[:12]}",
        idempotency_key=f"fraud-redteam-smoke-{uuid.uuid4().hex}",
        method="card",
        amount_minor=100,
        currency="EUR",
        card=CardInfo(bin="990001", last4="0000", brand="visa", country="IT", funding="credit", issuer_live=True),
        description="fraud-redteam stripe-check (test mode)",
        metadata={"kind": "smoke"},
    )
    result = await rail.settle(req)
    summary: dict[str, Any] = {
        "id": result.ref,
        "status": result.detail.get("status"),
        "risk_level": result.detail.get("risk_level"),
        "outcome_type": result.detail.get("outcome_type"),
        "settlement_status": result.status,
    }
    if result.status == "error":
        summary["error"] = result.detail.get("error_code") or result.detail.get("error") or result.detail.get("reason")
        summary["message"] = result.detail.get("message")
    return summary
