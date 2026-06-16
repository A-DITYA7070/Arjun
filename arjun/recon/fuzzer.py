"""Basic endpoint discovery via crawling and path fuzzing."""

from __future__ import annotations

import asyncio
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
from rich.console import Console

from arjun.core.transport import Transport


# Common paths to check even without a wordlist
DEFAULT_PATHS = [
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
    "/api", "/api/v1", "/api/v2",
    "/admin", "/login", "/logout", "/register", "/signup",
    "/dashboard", "/settings", "/profile",
    "/health", "/healthz", "/status", "/info",
    "/graphql", "/graphiql",
    "/swagger", "/swagger-ui", "/api-docs", "/openapi.json",
    "/.env", "/config", "/debug",
    "/wp-admin", "/wp-login.php",
    "/.git/HEAD", "/.svn/entries",
]


class Recon:
    """Endpoint discovery module."""

    def __init__(self, console: Console | None = None):
        self.console = console or Console()

    async def discover(self, target: str, transport: Transport) -> list[str]:
        """Discover endpoints via crawling + common path probing."""
        discovered: list[str] = []

        # Phase 1: Crawl links from the target page
        try:
            resp = await transport.get(target)
            if resp.is_html:
                crawled = self._extract_links(target, resp.body)
                discovered.extend(crawled)
                self.console.print(f"    Crawled {len(crawled)} links from target")
        except Exception:
            pass

        # Phase 2: Probe common paths
        probed = await self._probe_paths(target, transport)
        for url in probed:
            if url not in discovered:
                discovered.append(url)

        self.console.print(f"    Probed {len(probed)} common paths")

        return discovered

    def _extract_links(self, base_url: str, html: str) -> list[str]:
        """Extract same-origin links from HTML."""
        links: list[str] = []
        base_parsed = urlparse(base_url)

        try:
            soup = BeautifulSoup(html, "lxml")
        except Exception:
            soup = BeautifulSoup(html, "html.parser")

        for tag in soup.find_all(["a", "link", "script", "form", "img"]):
            href = tag.get("href") or tag.get("src") or tag.get("action")
            if not href:
                continue

            full_url = urljoin(base_url, href)
            parsed = urlparse(full_url)

            # Same origin only
            if parsed.netloc == base_parsed.netloc:
                clean = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                if clean not in links and clean != base_url:
                    links.append(clean)

        return links

    async def _probe_paths(self, target: str, transport: Transport) -> list[str]:
        """Probe common paths and return those that respond."""
        found: list[str] = []
        base = target.rstrip("/")

        async def probe(path: str) -> str | None:
            url = f"{base}{path}"
            try:
                resp = await transport.get(url)
                if resp.status_code not in (404, 502, 503):
                    return url
            except Exception:
                pass
            return None

        # Run probes concurrently
        tasks = [probe(p) for p in DEFAULT_PATHS]
        results = await asyncio.gather(*tasks)

        for r in results:
            if r:
                found.append(r)

        return found
