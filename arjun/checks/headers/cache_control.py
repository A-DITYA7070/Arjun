"""Cache-Control header analysis for sensitive pages."""

from __future__ import annotations

from arjun.checks.base import BaseCheck
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Response

SENSITIVE_PATH_KEYWORDS = [
    "login", "auth", "account", "profile", "admin",
    "dashboard", "settings", "password", "token",
    "checkout", "payment", "billing",
]


class CacheControlCheck(BaseCheck):
    check_id = "header_cache_control"
    name = "Cache-Control"
    category = "headers"

    async def run(self, url: str, response: Response) -> list[Finding]:
        findings: list[Finding] = []
        headers = {k.lower(): v for k, v in response.headers.items()}

        cc = headers.get("cache-control", "")
        pragma = headers.get("pragma", "")

        # Determine if this is a sensitive page
        url_lower = url.lower()
        is_sensitive = any(kw in url_lower for kw in SENSITIVE_PATH_KEYWORDS)

        if not cc:
            if is_sensitive:
                findings.append(Finding(
                    title="Missing Cache-Control on Sensitive Page",
                    severity=Severity.MEDIUM,
                    confidence=75,
                    url=url,
                    check_id="header_cache_no_store",
                    description=(
                        "Cache-Control header is missing on a page that appears to handle "
                        "sensitive data. Responses may be cached by browsers or proxies."
                    ),
                    evidence="Cache-Control header not present",
                    remediation="Add: Cache-Control: no-store, no-cache, must-revalidate",
                    raw_headers=dict(response.headers),
                ))
            return findings

        cc_lower = cc.lower()

        # Sensitive page without no-store
        if is_sensitive and "no-store" not in cc_lower:
            findings.append(Finding(
                title="Sensitive Page Missing no-store Directive",
                severity=Severity.MEDIUM,
                confidence=70,
                url=url,
                check_id="header_cache_no_store",
                description="Sensitive page does not use no-store, allowing browser/proxy caching.",
                evidence=f"Cache-Control: {cc}",
                remediation="Add no-store directive for sensitive pages.",
                raw_headers=dict(response.headers),
            ))

        # Public caching of sensitive content
        if is_sensitive and "public" in cc_lower:
            findings.append(Finding(
                title="Sensitive Page Set to Public Cache",
                severity=Severity.MEDIUM,
                confidence=80,
                url=url,
                check_id="header_cache_public_sensitive",
                description="Sensitive page is explicitly marked as publicly cacheable.",
                evidence=f"Cache-Control: {cc}",
                remediation="Change to: Cache-Control: no-store, private",
                raw_headers=dict(response.headers),
            ))

        return findings
