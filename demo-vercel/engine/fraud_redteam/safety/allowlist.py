"""Constraint 1: requests go only to allowlisted origins.

Every outbound HTTP client in the project is built here. Adapters, settlement rails
and the LLM agent receive a client; they never create one. The check runs in the
transport, so it sees the URL actually dialled, including after redirects.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import httpx
import yaml
from pydantic import BaseModel

ClientKind = Literal["target", "stripe", "obp", "llm"]

DEFAULT_CONFIG_PATH = Path("config/safety.yaml")


class TargetNotAllowed(RuntimeError):
    pass


class TargetEntry(BaseModel):
    base_url: str
    in_process: bool = False  # served by httpx.ASGITransport, no real network


class SafetyConfig(BaseModel):
    targets: dict[str, TargetEntry]
    allowed_origins: dict[ClientKind, list[str]]  # kind -> ["scheme://host:port", ...]
    allowed_test_email_domains: list[str] = ["example.com", "example.org", "example.net"]


def origin_of(url: str | httpx.URL) -> str:
    """Normalise to scheme://host:port with an explicit port."""
    parts = urlsplit(str(url))
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    return f"{scheme}://{host}:{port}"


def load_safety_config(path: Path = DEFAULT_CONFIG_PATH) -> SafetyConfig:
    with open(path, encoding="utf-8") as fh:
        return SafetyConfig.model_validate(yaml.safe_load(fh))


class AllowlistTransport(httpx.AsyncBaseTransport):
    def __init__(self, inner: httpx.AsyncBaseTransport, allowed: list[str], kind: str) -> None:
        self._inner = inner
        self._allowed = {origin_of(o) for o in allowed}
        self._kind = kind

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        origin = origin_of(request.url)
        if origin not in self._allowed:
            raise TargetNotAllowed(
                f"{self._kind} request to {origin} blocked: not in config/safety.yaml allowed_origins.{self._kind}"
            )
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


def check_target(config: SafetyConfig, target: str) -> TargetEntry:
    """Fail the run before any I/O when the scenario names a target not in the allowlist."""
    entry = config.targets.get(target)
    if entry is None:
        raise TargetNotAllowed(f"target {target!r} is not defined in config/safety.yaml targets")
    if origin_of(entry.base_url) not in {origin_of(o) for o in config.allowed_origins.get("target", [])}:
        raise TargetNotAllowed(f"target {target!r} ({entry.base_url}) is not in allowed_origins.target")
    return entry


def build_client(
    config: SafetyConfig,
    kind: ClientKind,
    *,
    base_url: str = "",
    inner: httpx.AsyncBaseTransport | None = None,
    timeout: float = 20.0,
    headers: dict[str, str] | None = None,
) -> httpx.AsyncClient:
    """The only way to obtain an HTTP client.

    trust_env=False: no proxy or certificate settings from the environment (no proxies at all).
    follow_redirects=False: a redirect cannot leave the allowlist silently.
    """
    allowed = config.allowed_origins.get(kind, [])
    if not allowed:
        raise TargetNotAllowed(f"no allowed origins configured for client kind {kind!r}")
    if base_url and origin_of(base_url) not in {origin_of(o) for o in allowed}:
        raise TargetNotAllowed(f"{kind} base_url {base_url} is not in allowed_origins.{kind}")
    transport = AllowlistTransport(inner or httpx.AsyncHTTPTransport(retries=1), allowed, kind)
    return httpx.AsyncClient(
        base_url=base_url,
        transport=transport,
        trust_env=False,
        follow_redirects=False,
        timeout=timeout,
        headers=headers,
    )
