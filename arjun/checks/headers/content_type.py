"""Content-Type and X-Content-Type-Options header analysis."""

from __future__ import annotations

from arjun.checks.base import BaseCheck
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Response


class ContentTypeCheck(BaseCheck):
    check_id = "header_content_type"
    name = "Content-Type Options"
    category = "headers"

    async def run(self, url: str, response: Response) -> list[Finding]:
        findings: list[Finding] = []
        headers = {k.lower(): v for k, v in response.headers.items()}

        # X-Content-Type-Options
        xcto = headers.get("x-content-type-options", "")
        if not xcto:
            findings.append(Finding(
                title="Missing X-Content-Type-Options Header",
                severity=Severity.LOW,
                confidence=80,
                url=url,
                check_id="header_content_type_missing",
                description=(
                    "X-Content-Type-Options is not set. Browsers may MIME-sniff "
                    "the response, potentially treating non-executable content as executable."
                ),
                evidence="Header not present",
                remediation="Add: X-Content-Type-Options: nosniff",
                raw_headers=dict(response.headers),
            ))
        elif xcto.strip().lower() != "nosniff":
            findings.append(Finding(
                title=f"X-Content-Type-Options Invalid Value: {xcto}",
                severity=Severity.LOW,
                confidence=85,
                url=url,
                check_id="header_content_type_invalid",
                description=f"X-Content-Type-Options is set to '{xcto}' instead of 'nosniff'.",
                evidence=f"X-Content-Type-Options: {xcto}",
                remediation="Set to: X-Content-Type-Options: nosniff",
                raw_headers=dict(response.headers),
            ))

        # Check Content-Type header itself
        ct = headers.get("content-type", "")
        if not ct:
            findings.append(Finding(
                title="Missing Content-Type Header",
                severity=Severity.LOW,
                confidence=70,
                url=url,
                check_id="header_content_type_no_ct",
                description="No Content-Type header set. Browser may interpret content incorrectly.",
                evidence="Content-Type header not present",
                remediation="Set appropriate Content-Type header for all responses.",
                raw_headers=dict(response.headers),
            ))
        elif response.is_html and "charset" not in ct.lower():
            findings.append(Finding(
                title="Content-Type Missing Charset",
                severity=Severity.INFO,
                confidence=60,
                url=url,
                check_id="header_content_type_no_charset",
                description="HTML response Content-Type does not specify charset. May allow charset-based XSS.",
                evidence=f"Content-Type: {ct}",
                remediation="Add charset: Content-Type: text/html; charset=UTF-8",
                raw_headers=dict(response.headers),
            ))

        return findings
