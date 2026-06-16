"""Strict-Transport-Security header analysis."""

from __future__ import annotations

from arjun.checks.base import BaseCheck
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Response

MIN_MAX_AGE = 31536000  # 1 year in seconds


class HSTSCheck(BaseCheck):
    check_id = "header_hsts"
    name = "Strict-Transport-Security"
    category = "headers"

    async def run(self, url: str, response: Response) -> list[Finding]:
        findings: list[Finding] = []
        headers = {k.lower(): v for k, v in response.headers.items()}

        hsts = headers.get("strict-transport-security", "")

        if not hsts:
            # Only flag if target is HTTPS
            if url.startswith("https://"):
                findings.append(Finding(
                    title="Missing Strict-Transport-Security Header",
                    severity=Severity.MEDIUM,
                    confidence=90,
                    url=url,
                    check_id="header_hsts_missing",
                    description=(
                        "HSTS header is not set. Users can be downgraded to HTTP via "
                        "MITM attacks (SSL stripping)."
                    ),
                    evidence="Header not present in HTTPS response",
                    remediation=(
                        "Add: Strict-Transport-Security: max-age=31536000; "
                        "includeSubDomains; preload"
                    ),
                    raw_headers=dict(response.headers),
                ))
            return findings

        # Parse max-age
        max_age = 0
        for part in hsts.split(";"):
            part = part.strip().lower()
            if part.startswith("max-age"):
                try:
                    max_age = int(part.split("=")[1].strip())
                except (IndexError, ValueError):
                    pass

        if max_age < MIN_MAX_AGE:
            findings.append(Finding(
                title=f"HSTS max-age Too Low ({max_age}s)",
                severity=Severity.LOW,
                confidence=85,
                url=url,
                check_id="header_hsts_low_max_age",
                description=(
                    f"HSTS max-age is {max_age} seconds "
                    f"(minimum recommended: {MIN_MAX_AGE}s / 1 year)."
                ),
                evidence=f"Strict-Transport-Security: {hsts}",
                remediation="Set max-age to at least 31536000 (1 year).",
                raw_headers=dict(response.headers),
            ))

        hsts_lower = hsts.lower()
        if "includesubdomains" not in hsts_lower:
            findings.append(Finding(
                title="HSTS Missing includeSubDomains",
                severity=Severity.LOW,
                confidence=75,
                url=url,
                check_id="header_hsts_no_subdomains",
                description="HSTS does not include subdomains, leaving them vulnerable.",
                evidence=f"Strict-Transport-Security: {hsts}",
                remediation="Add includeSubDomains to HSTS header.",
                raw_headers=dict(response.headers),
            ))

        if "preload" not in hsts_lower:
            findings.append(Finding(
                title="HSTS Missing preload Directive",
                severity=Severity.INFO,
                confidence=70,
                url=url,
                check_id="header_hsts_no_preload",
                description="HSTS is not set for browser preload list inclusion.",
                evidence=f"Strict-Transport-Security: {hsts}",
                remediation="Add preload directive and submit to hstspreload.org.",
                raw_headers=dict(response.headers),
            ))

        return findings
