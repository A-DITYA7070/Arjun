"""HTTP transport layer — async client with Burp proxy support."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

import httpx

from arjun.core.config import ArjunConfig, ProxyConfig


@dataclass
class Response:
    """Normalized HTTP response."""
    url: str
    status_code: int
    headers: dict[str, str]
    body: str
    elapsed_ms: float
    request_method: str
    request_headers: dict[str, str]
    cookies: dict[str, str] = field(default_factory=dict)

    @property
    def is_html(self) -> bool:
        ct = self.headers.get("content-type", "")
        return "text/html" in ct

    @property
    def is_json(self) -> bool:
        ct = self.headers.get("content-type", "")
        return "application/json" in ct


class Transport:
    """Async HTTP client that routes all traffic through the configured proxy."""

    def __init__(self, config: ArjunConfig):
        self._config = config
        self._proxy_cfg = config.proxy
        self._rate_limit = config.scanner.rate_limit
        self._semaphore = asyncio.Semaphore(config.scanner.threads)
        self._client: httpx.AsyncClient | None = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            proxy_url = self._proxy_cfg.url
            self._client = httpx.AsyncClient(
                proxy=proxy_url,
                verify=self._proxy_cfg.ssl_verify,
                timeout=httpx.Timeout(30.0, connect=10.0),
                follow_redirects=False,
                http2=True,
                limits=httpx.Limits(
                    max_connections=self._config.scanner.threads,
                    max_keepalive_connections=self._config.scanner.threads,
                ),
            )
        return self._client

    async def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        data: Any = None,
        json_data: Any = None,
        params: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        follow_redirects: bool = False,
    ) -> Response:
        """Send an HTTP request through the proxy."""
        async with self._semaphore:
            client = await self._get_client()
            resp = await client.request(
                method=method.upper(),
                url=url,
                headers=headers,
                data=data,
                json=json_data,
                params=params,
                cookies=cookies,
                follow_redirects=follow_redirects,
            )
            return Response(
                url=str(resp.url),
                status_code=resp.status_code,
                headers=dict(resp.headers),
                body=resp.text,
                elapsed_ms=resp.elapsed.total_seconds() * 1000,
                request_method=method.upper(),
                request_headers=dict(resp.request.headers),
                cookies={k: v for k, v in resp.cookies.items()},
            )

    async def get(self, url: str, **kwargs: Any) -> Response:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> Response:
        return await self.request("POST", url, **kwargs)

    async def put(self, url: str, **kwargs: Any) -> Response:
        return await self.request("PUT", url, **kwargs)

    async def delete(self, url: str, **kwargs: Any) -> Response:
        return await self.request("DELETE", url, **kwargs)

    async def options(self, url: str, **kwargs: Any) -> Response:
        return await self.request("OPTIONS", url, **kwargs)

    async def head(self, url: str, **kwargs: Any) -> Response:
        return await self.request("HEAD", url, **kwargs)

    async def close(self) -> None:
        if self._client and not self._client.is_closed:
            await self._client.aclose()
            self._client = None
