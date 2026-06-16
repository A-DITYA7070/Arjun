"""Server information disclosure header analysis."""

from __future__ import annotations

from arjun.checks.base import BaseCheck
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Response

INFO_HEADERS = {
    "server": "Server software and version",
    "x-powered-by": "Backend technology/framework",
    "x-aspnet-version": "ASP.NET version",
    "x-aspnetmvc-version": "ASP.NET MVC version",
    "x-generator": "CMS or site generator",
    "x-drupal-cache": "Drupal CMS",
    "x-varnish": "Varnish cache server",
    "x-runtime": "Application runtime information",
    "x-version": "Application version",
}


class ServerInfoCheck(BaseCheck):
    check_id = "header_server_info"
    name = "Server Information Disclosure"
    category = "headers"

    async def run(self, url: str, response: Response) -> list[Finding]:
        findings: list[Finding] = []
        headers = {k.lower(): v for k, v in response.headers.items()}

        for header_name, description in INFO_HEADERS.items():
            value = headers.get(header_name, "")
            if not value:
                continue

            # Check if version info is disclosed (has numbers)
            has_version = any(c.isdigit() for c in value)

            if has_version:
                findings.append(Finding(
                    title=f"Server Version Disclosed: {header_name}: {value}",
                    severity=Severity.LOW,
                    confidence=90,
                    url=url,
                    check_id="header_server_info",
                    description=(
                        f"{description}. Version information disclosed: {value}. "
                        "This helps attackers identify known vulnerabilities."
                    ),
                    evidence=f"{header_name}: {value}",
                    remediation=f"Remove or suppress the {header_name} header, or remove version info.",
                    raw_headers=dict(response.headers),
                ))
            elif header_name in ("x-powered-by", "x-generator"):
                findings.append(Finding(
                    title=f"Technology Disclosed: {header_name}: {value}",
                    severity=Severity.INFO,
                    confidence=85,
                    url=url,
                    check_id="header_server_info",
                    description=f"{description}: {value}",
                    evidence=f"{header_name}: {value}",
                    remediation=f"Remove the {header_name} header.",
                    raw_headers=dict(response.headers),
                ))

        # X-XSS-Protection (deprecated but still seen)
        xxp = headers.get("x-xss-protection", "")
        if xxp:
            if xxp.strip() == "0":
                pass  # Intentionally disabled — correct for modern browsers
            elif "1" in xxp and "mode=block" not in xxp.lower():
                findings.append(Finding(
                    title="X-XSS-Protection Without mode=block",
                    severity=Severity.INFO,
                    confidence=60,
                    url=url,
                    check_id="header_xxp_no_block",
                    description=(
                        "X-XSS-Protection is enabled but without mode=block. "
                        "Note: This header is deprecated in modern browsers."
                    ),
                    evidence=f"X-XSS-Protection: {xxp}",
                    remediation="Set to: X-XSS-Protection: 0 (rely on CSP instead)",
                    raw_headers=dict(response.headers),
                ))

        return findings
