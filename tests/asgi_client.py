"""Synchronous test facade over HTTPX's in-process ASGI transport.

The installed Starlette TestClient hangs in BlockingPortal.call before it
dispatches even a trivial async route in this Python runtime. ASGITransport
keeps requests in-process and needs no server or network service.
"""

from __future__ import annotations

import asyncio
from typing import Any

import anyio.to_thread
import httpx
from fastapi import FastAPI


class ASGIClient:
    """Small sync facade used by the existing synchronous API tests."""

    def __init__(self, app: FastAPI) -> None:
        self.app = app

    def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        async def send() -> httpx.Response:
            # This constrained Python runtime also fails to wake the asyncio
            # loop from AnyIO's worker thread. The API fixtures use small,
            # local operations, so run Starlette's sync wrappers inline here.
            # This validates endpoint behavior, not production thread-pool
            # scheduling or concurrency.
            original_run_sync = anyio.to_thread.run_sync

            async def run_inline(
                func: Any,
                *args: Any,
                abandon_on_cancel: bool = False,
                cancellable: bool | None = None,
                limiter: Any = None,
            ) -> Any:
                del abandon_on_cancel, cancellable, limiter
                return func(*args)

            anyio.to_thread.run_sync = run_inline
            transport = httpx.ASGITransport(app=self.app)
            try:
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://testserver"
                ) as client:
                    return await client.request(method, url, **kwargs)
            finally:
                anyio.to_thread.run_sync = original_run_sync

        return asyncio.run(send())

    def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return self.request("POST", url, **kwargs)
