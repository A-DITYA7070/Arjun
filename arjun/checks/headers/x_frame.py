"""X-Frame-Options header analysis."""

from __future__ import annotations

from arjun.checks.base import BaseCheck
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Response


class XFrameOptionsCheck(BaseCheck):
    check_id = "header_x_frame"
    name = "X-Frame-Options"
    category = "headers"

    async def run(self, url: str, response: Response) -> list[Finding]:
        findings: list[Finding] = []
        headers = {k.lower(): v for k, v in response.headers.items()}

        xfo = headers.get("x-frame-options", "")

        if not xfo:
            # Check if CSP frame-ancestors is set instead
            csp = headers.get("content-security-policy", "")
            if "frame-ancestors" in csp.lower():
                return findings  # CSP frame-ancestors is the modern replacement

            severity = Severity.MEDIUM if response.is_html else Severity.INFO
            findings.append(Finding(
                title="Missing X-Frame-Options Header",
                severity=severity,
                confidence=80 if response.is_html else 35,
                url=url,
                check_id="header_x_frame_missing",
                description=(
                    "X-Frame-Options is not set and no CSP frame-ancestors directive found. "
                    "The page can be framed, enabling clickjacking attacks."
                ),
                evidence="Header not present in response",
                remediation="Add X-Frame-Options: DENY or SAMEORIGIN, or use CSP frame-ancestors.",
                raw_headers=dict(response.headers),
            ))
            return findings

        xfo_upper = xfo.strip().upper()

        if xfo_upper == "ALLOWALL":
            findings.append(Finding(
                title="X-Frame-Options Set to ALLOWALL",
                severity=Severity.MEDIUM,
                confidence=90,
                url=url,
                check_id="header_x_frame_allowall",
                description="X-Frame-Options is set to ALLOWALL, providing no clickjacking protection.",
                evidence=f"X-Frame-Options: {xfo}",
                remediation="Change to DENY or SAMEORIGIN.",
                raw_headers=dict(response.headers),
            ))

        if xfo_upper.startswith("ALLOW-FROM"):
            findings.append(Finding(
                title="X-Frame-Options Uses Deprecated ALLOW-FROM",
                severity=Severity.LOW,
                confidence=85,
                url=url,
                check_id="header_x_frame_allow_from",
                description="ALLOW-FROM is deprecated and not supported by modern browsers.",
                evidence=f"X-Frame-Options: {xfo}",
                remediation="Use CSP frame-ancestors directive instead of ALLOW-FROM.",
                raw_headers=dict(response.headers),
            ))

        return findings
