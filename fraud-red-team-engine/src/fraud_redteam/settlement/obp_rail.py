"""Settlement of approved BANK TRANSFERS on the Open Bank Project sandbox.

Flow (DirectLogin, then transaction requests between the user's own sandbox accounts):
1. POST /my/logins/direct with the DirectLogin header -> token
2. pick the payer account (mapped deterministically from the simulated account number)
   and the merchant account (both owned by the sandbox user)
3. POST .../owner/transaction-request-types/SANDBOX_TAN/transaction-requests
4. if the request comes back INITIATED with a challenge (amount above the bank's
   challenge threshold), answer it with the sandbox answer and read the final status

The httpx client comes from fraud_redteam.safety.build_client(cfg, "obp", ...), so only
the allowlisted sandbox host is reachable. Credentials come from the environment.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
from dataclasses import dataclass, field
from typing import Any

import httpx

from fraud_redteam.models import SettlementRequest, SettlementResult
from fraud_redteam.settlement.base import SettlementRail

SANDBOX_CHALLENGE_ANSWER = "123"


class OBPError(RuntimeError):
    pass


class OBPAuthError(OBPError):
    """DirectLogin refused or unusable. Never retried: failed logins lock the sandbox user."""


# HTTP statuses that mean the bank refused this payment (validation, limits, business rules).
# Everything else (401, 403, 404, 429, 5xx, ...) is a technical failure: status "error",
# which the metrics exclude instead of counting it as a refusal.
BUSINESS_REFUSAL_HTTP = frozenset({400, 409, 422})


def _failure_status(http_status: int) -> str:
    return "rail_declined" if http_status in BUSINESS_REFUSAL_HTTP else "error"


@dataclass
class OBPAccount:
    bank_id: str
    account_id: str
    label: str = ""
    balance: str | None = None
    currency: str | None = None

    @property
    def key(self) -> str:
        return f"{self.bank_id}/{self.account_id}"


@dataclass
class OBPSettings:
    base_url: str
    consumer_key: str
    username: str
    password: str
    api_version: str = "v5.1.0"
    tr_api_version: str = "v5.1.0"  # transaction requests (v5.1.0 routes to the v4.0.0 handler)
    transaction_request_type: str = "SANDBOX_TAN"
    payer_accounts: list[str] = field(default_factory=list)  # "BANK_ID/ACCOUNT_ID"
    merchant_account: str | None = None

    @classmethod
    def from_env(cls) -> "OBPSettings":
        missing = [n for n in ("OBP_BASE_URL", "OBP_CONSUMER_KEY", "OBP_USERNAME", "OBP_PASSWORD") if not os.environ.get(n)]
        if missing:
            raise OBPError(f"missing environment variables for Open Bank Project: {', '.join(missing)} (set them in .env)")
        return cls(
            base_url=os.environ["OBP_BASE_URL"].rstrip("/"),
            consumer_key=os.environ["OBP_CONSUMER_KEY"],
            username=os.environ["OBP_USERNAME"],
            password=os.environ["OBP_PASSWORD"],
            api_version=os.environ.get("OBP_API_VERSION", "v5.1.0"),
            tr_api_version=os.environ.get("OBP_TR_API_VERSION", "v5.1.0"),
            transaction_request_type=os.environ.get("OBP_TRANSACTION_REQUEST_TYPE", "SANDBOX_TAN"),
            payer_accounts=[a.strip() for a in os.environ.get("OBP_PAYER_ACCOUNTS", "").split(",") if a.strip()],
            merchant_account=os.environ.get("OBP_MERCHANT_ACCOUNT") or None,
        )


def _error_text(resp: httpx.Response) -> str:
    try:
        body = resp.json()
        return str(body.get("message") or body)[:300]
    except ValueError:
        return resp.text[:300]


class OBPClient:
    """Thin DirectLogin client over an allowlisted httpx.AsyncClient."""

    def __init__(self, client: httpx.AsyncClient, settings: OBPSettings) -> None:
        self.client = client
        self.s = settings
        self._token: str | None = None
        # A failed login is remembered for the client's lifetime and never sent again: OBP locks
        # the user after a few bad logins. The lock makes login single-flight for concurrent callers.
        self._login_failed: str | None = None
        self._login_lock = asyncio.Lock()

    def _url(self, path: str, version: str | None = None) -> str:
        return f"{self.s.base_url}/obp/{version or self.s.api_version}{path}"

    LOGIN_PATHS = ("/my/logins/direct", "/obp/v6.0.0/my/logins/direct")

    async def login(self, stale_token: str | None = None) -> None:
        """Get a token, at most one failed attempt per client.

        stale_token: the token a request was just refused with (401). If another caller has
        already replaced it, nothing is sent.
        """
        async with self._login_lock:
            if self._login_failed is not None:
                raise OBPAuthError(self._login_failed)
            if self._token is not None and self._token != stale_token:
                return
            self._token = None
            try:
                self._token = await self._direct_login()
            except Exception as exc:
                err = exc if isinstance(exc, OBPAuthError) else OBPAuthError(f"DirectLogin failed: {type(exc).__name__}: {exc}")
                self._login_failed = str(err)
                if err is exc:
                    raise
                raise err from exc

    async def _direct_login(self) -> str:
        # OBP splits the DirectLogin header on "," and strips quotes, with no escaping: such a
        # password always fails, and every failed attempt counts toward the account lockout.
        for name, value in (("username", self.s.username), ("password", self.s.password)):
            if "," in value or '"' in value:
                raise OBPAuthError(
                    f"the OBP {name} contains a comma or a double quote, which DirectLogin cannot carry; "
                    f"change it on the sandbox and run scripts/set_obp_credentials.py again"
                )
        header = f'DirectLogin username="{self.s.username}", password="{self.s.password}", consumer_key="{self.s.consumer_key}"'
        for path in self.LOGIN_PATHS:
            resp = await self.client.post(
                f"{self.s.base_url}{path}",
                headers={"DirectLogin": header, "Content-Type": "application/json"},
            )
            if resp.status_code not in (404, 405):
                break
        if resp.status_code not in (200, 201):
            raise OBPAuthError(f"DirectLogin failed ({resp.status_code}): {_error_text(resp)}")
        try:
            body = resp.json()
        except ValueError:
            body = None
        token = body.get("token") if isinstance(body, dict) else None
        if not token or not isinstance(token, str):
            raise OBPAuthError("DirectLogin returned no token")
        return token

    async def request(self, method: str, path: str, *, version: str | None = None, json: Any = None) -> httpx.Response:
        """Authenticated call. On 401 (token expired or revoked) logs in again once and retries once:
        a 401 means the request was not executed, so the retry cannot duplicate a payment."""
        if self._token is None:
            await self.login()
        used = self._token
        resp = await self._send(method, path, version, json, used)
        if resp.status_code == 401:
            await self.login(stale_token=used)  # raises OBPAuthError if the credentials no longer work
            resp = await self._send(method, path, version, json, self._token)
        return resp

    async def _send(self, method: str, path: str, version: str | None, json: Any, token: str | None) -> httpx.Response:
        headers = {"DirectLogin": f'token="{token}"', "Content-Type": "application/json"}
        return await self.client.request(method, self._url(path, version), headers=headers, json=json)

    async def my_accounts(self) -> list[OBPAccount]:
        resp = await self.request("GET", "/my/accounts")
        if resp.status_code != 200:
            raise OBPError(f"listing accounts failed ({resp.status_code}): {_error_text(resp)}")
        accounts = []
        for a in resp.json().get("accounts", []):
            accounts.append(OBPAccount(bank_id=a.get("bank_id", ""), account_id=a.get("id") or a.get("account_id", ""), label=a.get("label") or ""))
        return accounts

    async def current_user_id(self) -> str:
        resp = await self.request("GET", "/users/current")
        if resp.status_code != 200:
            raise OBPError(f"reading the current user failed ({resp.status_code}): {_error_text(resp)}")
        return resp.json().get("user_id", "")

    async def create_account(self, bank_id: str, user_id: str, label: str, currency: str = "EUR") -> OBPAccount:
        """Create a sandbox account owned by the logged-in user (OBP requires a zero opening balance)."""
        body = {
            "user_id": user_id,
            "label": label,
            "product_code": "fraud-redteam",
            "balance": {"currency": currency, "amount": "0"},
            "branch_id": "",
            "account_routings": [],
        }
        resp = await self.request("POST", f"/banks/{bank_id}/accounts", json=body)
        if resp.status_code not in (200, 201):
            raise OBPError(f"creating an account at {bank_id} failed ({resp.status_code}): {_error_text(resp)}")
        data = resp.json()
        return OBPAccount(bank_id=data.get("bank_id", bank_id), account_id=data.get("account_id") or data.get("id", ""), label=label)

    async def account_balance(self, acc: OBPAccount) -> OBPAccount:
        resp = await self.request("GET", f"/my/banks/{acc.bank_id}/accounts/{acc.account_id}/account")
        if resp.status_code == 200:
            body = resp.json()
            bal = body.get("balance") or (body.get("balances") or [{}])[0].get("balance") or {}
            acc.balance, acc.currency = bal.get("amount"), bal.get("currency")
        return acc

    def _tr_base(self, payer: OBPAccount) -> str:
        return (
            f"/banks/{payer.bank_id}/accounts/{payer.account_id}/owner"
            f"/transaction-request-types/{self.s.transaction_request_type}/transaction-requests"
        )

    async def create_transaction_request(self, payer: OBPAccount, payee: OBPAccount, amount: str, currency: str, description: str) -> dict:
        body = {
            "to": {"bank_id": payee.bank_id, "account_id": payee.account_id},
            "value": {"currency": currency, "amount": amount},
            "description": description,
        }
        resp = await self.request("POST", self._tr_base(payer), version=self.s.tr_api_version, json=body)
        if resp.status_code not in (200, 201):
            return {"_http_status": resp.status_code, "_error": _error_text(resp)}
        return resp.json()

    async def answer_challenge(self, payer: OBPAccount, tr_id: str, challenge_id: str, answer: str = SANDBOX_CHALLENGE_ANSWER) -> dict:
        resp = await self.request(
            "POST", f"{self._tr_base(payer)}/{tr_id}/challenge", version=self.s.tr_api_version,
            json={"id": challenge_id, "answer": answer},
        )
        if resp.status_code not in (200, 201, 202):
            return {"_http_status": resp.status_code, "_error": _error_text(resp)}
        return resp.json()


def _challenge_id(tr: dict) -> str | None:
    ch = tr.get("challenge")
    if isinstance(ch, dict) and ch.get("id"):
        return ch["id"]
    chs = tr.get("challenges")
    if isinstance(chs, list) and chs and isinstance(chs[0], dict):
        return chs[0].get("id")
    return None


class OBPRail(SettlementRail):
    name = "obp"

    def __init__(self, client: httpx.AsyncClient, settings: OBPSettings) -> None:
        self.api = OBPClient(client, settings)
        self.settings = settings
        self._payers: list[OBPAccount] | None = None
        self._merchant: OBPAccount | None = None
        self._prepare_lock = asyncio.Lock()

    def _disable(self, exc: BaseException) -> None:
        if self.unavailable_reason is None:
            self.unavailable_reason = f"{type(exc).__name__}: {exc}"[:300]

    async def _prepare(self) -> None:
        """Login and account resolution, once per run. Any failure here is permanent for the run
        (wrong credentials, missing accounts, malformed account ids): the rail switches itself off
        instead of trying again on every payment, which would also lock the sandbox user.
        Serialized, so concurrent first payments (serve mode) cannot each send a login."""
        async with self._prepare_lock:
            if self.unavailable_reason is not None:
                raise OBPAuthError(self.unavailable_reason)
            try:
                if self.api._token is None:
                    await self.api.login()
                await self._resolve_accounts()
            except Exception as exc:
                self._disable(exc)
                raise

    async def _resolve_accounts(self) -> None:
        if self._payers is not None:
            return

        def parse(key: str) -> OBPAccount:
            bank_id, sep, account_id = key.strip().partition("/")
            if not (sep and bank_id and account_id):
                raise OBPError(f"malformed OBP account '{key}': expected BANK_ID/ACCOUNT_ID")
            return OBPAccount(bank_id=bank_id, account_id=account_id)

        merchant = parse(self.settings.merchant_account) if self.settings.merchant_account else None
        configured_payers = [parse(k) for k in self.settings.payer_accounts]
        if merchant is not None and configured_payers:
            self._merchant, self._payers = merchant, configured_payers
            return
        owned = await self.api.my_accounts()
        if merchant is None:
            # payers from OBP_PAYER_ACCOUNTS if given, merchant = first other owned account
            payer_keys = {p.key for p in configured_payers}
            candidates = [a for a in owned if a.key not in payer_keys]
            merchant = candidates[0] if candidates else None
        payers = configured_payers or [a for a in owned if merchant is None or a.key != merchant.key]
        if merchant is None and configured_payers and len(owned) >= 2:
            raise OBPError(
                f"no owned OBP account left for the merchant: OBP_PAYER_ACCOUNTS lists all {len(owned)} owned "
                "accounts; set OBP_MERCHANT_ACCOUNT or remove one payer"
            )
        if merchant is None or not payers:
            raise OBPError(
                f"the sandbox user owns {len(owned)} account(s); at least 2 are needed (payer and merchant). "
                "Run `fraud-redteam obp-setup` or set OBP_PAYER_ACCOUNTS / OBP_MERCHANT_ACCOUNT."
            )
        self._merchant, self._payers = merchant, payers

    def payer_for(self, account_number: str) -> OBPAccount:
        assert self._payers
        idx = int(hashlib.sha256(account_number.encode()).hexdigest(), 16) % len(self._payers)
        return self._payers[idx]

    async def settle(self, req: SettlementRequest) -> SettlementResult:
        await self._prepare()
        assert self._merchant is not None
        try:
            return await self._settle(req)
        except OBPAuthError as exc:
            # re-login after a 401 was refused: the credentials stopped working mid-run
            self._disable(exc)
            raise

    async def _settle(self, req: SettlementRequest) -> SettlementResult:
        assert self._merchant is not None
        payer = self.payer_for(req.bank.account_number if req.bank else req.payment_id)
        amount = f"{req.amount_minor / 100:.2f}"
        description = f"fraud-redteam {req.metadata.get('run_id', '')} {req.payment_id}".strip()
        tr = await self.api.create_transaction_request(payer, self._merchant, amount, req.currency, description)
        detail: dict[str, Any] = {"payer": payer.key, "payee": self._merchant.key, "type": self.settings.transaction_request_type}
        if "_error" in tr:
            detail.update(http_status=tr["_http_status"], error=tr["_error"])
            return SettlementResult(rail="obp", status=_failure_status(tr["_http_status"]), live=True, detail=detail)
        tr_id = tr.get("id")
        obp_status = tr.get("status")
        detail.update(obp_status=obp_status, transaction_ids=tr.get("transaction_ids"))
        challenge_id = _challenge_id(tr)
        if obp_status not in ("COMPLETED",) and challenge_id:
            # The bank asked for strong customer authentication (amount above its challenge threshold).
            detail["challenge_required"] = True
            try:
                answered = await self.api.answer_challenge(payer, tr_id, challenge_id)
            except (OBPAuthError, httpx.HTTPError) as exc:
                # The transaction request already exists on OBP: keep it in the records as a live
                # result with its id (status error) instead of letting the router replace it with
                # a simulated settlement. A refused re-login also switches the rail off.
                if isinstance(exc, OBPAuthError):
                    self._disable(exc)
                detail.update(challenge_error=f"{type(exc).__name__}: {exc}"[:300])
                return SettlementResult(rail="obp", status="error", ref=tr_id, live=True, detail=detail)
            if "_error" in answered:
                detail.update(challenge_http_status=answered["_http_status"], challenge_error=answered["_error"])
                return SettlementResult(rail="obp", status=_failure_status(answered["_http_status"]), ref=tr_id, live=True, detail=detail)
            obp_status = answered.get("status", obp_status)
            detail.update(obp_status=obp_status, transaction_ids=answered.get("transaction_ids"))
        if obp_status == "COMPLETED":
            return SettlementResult(rail="obp", status="settled", ref=tr_id, live=True, detail=detail)
        if obp_status in ("INITIATED", "PENDING", "NEXT_CHALLENGE_PENDING", "FORWARDED"):
            return SettlementResult(rail="obp", status="pending", ref=tr_id, live=True, detail=detail)
        return SettlementResult(rail="obp", status="rail_declined", ref=tr_id, live=True, detail=detail)


SETUP_LABELS = ("fraud-redteam merchant", "fraud-redteam payer A", "fraud-redteam payer B")


async def obp_setup(client: httpx.AsyncClient, settings: OBPSettings, bank_id: str, total: int = 3) -> dict[str, Any]:
    """Make sure the sandbox user owns `total` accounts (1 merchant + payers) for the OBP rail.

    Only creates what is missing, in the user's own sandbox, with zero balance.
    """
    api = OBPClient(client, settings)
    await api.login()
    owned = await api.my_accounts()
    created: list[OBPAccount] = []
    if len(owned) < total:
        user_id = await api.current_user_id()
        for label in SETUP_LABELS[len(owned):total]:
            created.append(await api.create_account(bank_id, user_id, label))
    return {
        "already_owned": [a.key for a in owned],
        "created": [{"account": a.key, "label": a.label} for a in created],
    }


async def obp_smoke(client: httpx.AsyncClient, settings: OBPSettings) -> dict[str, Any]:
    """Read-only check for `fraud-redteam obp-check`: login, list accounts and balances."""
    api = OBPClient(client, settings)
    await api.login()
    accounts = [await api.account_balance(a) for a in await api.my_accounts()]
    return {
        "base_url": settings.base_url,
        "login": "ok",
        "accounts": [{"account": a.key, "label": a.label, "balance": a.balance, "currency": a.currency} for a in accounts],
    }
