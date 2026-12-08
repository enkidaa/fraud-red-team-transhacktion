"""Bridge from the safety-built httpx client to the httpx2 client the anthropic SDK requires.

The installed anthropic SDK (2.x) only accepts an `httpx2.AsyncClient`, while
safety.build_client (and AgentContext.http_client_factory) return an `httpx.AsyncClient`.
This transport forwards every request the SDK makes through the safety-built client, so
the allowlist (AllowlistTransport), trust_env=False and follow_redirects=False still apply
to the bytes that actually leave the process. The httpx2 client has no network of its own.
"""

from __future__ import annotations

import httpx
import httpx2


class SafetyBridgeTransport(httpx2.AsyncBaseTransport):
    def __init__(self, inner: httpx.AsyncClient) -> None:
        self._inner = inner

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        body = await request.aread()
        timeout = request.extensions.get("timeout")
        outbound = self._inner.build_request(
            request.method,
            str(request.url),
            headers=list(request.headers.raw),
            content=body,
            extensions={"timeout": timeout} if timeout else None,
        )
        response = await self._inner.send(outbound, stream=True)
        try:
            try:
                # raw (still encoded) bytes: httpx2 decodes them again from content-encoding
                raw = b"".join([chunk async for chunk in response.aiter_raw()])
                headers = list(response.headers.raw)
            except httpx.StreamConsumed:
                # body already in memory (in-process / mock transports) and decoded: drop encoding headers
                raw = response.content
                headers = [
                    (k, v) for k, v in response.headers.raw if k.lower() not in (b"content-encoding", b"content-length")
                ]
        finally:
            await response.aclose()
        return httpx2.Response(response.status_code, headers=headers, content=raw, request=request)

    async def aclose(self) -> None:
        await self._inner.aclose()


def bridged_client(inner: httpx.AsyncClient, timeout_s: float) -> httpx2.AsyncClient:
    return httpx2.AsyncClient(
        transport=SafetyBridgeTransport(inner),
        timeout=timeout_s,
        trust_env=False,
        follow_redirects=False,
    )
