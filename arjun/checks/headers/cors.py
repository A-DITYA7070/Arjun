"""CORS misconfiguration analysis."""

from __future__ import annotations

from arjun.checks.base import BaseCheck
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Response


class CORSCheck(BaseCheck):
    check_id = "header_cors"
    name = "CORS Configuration"
    category = "headers"

    async def run(self, url: str, response: Response) -> list[Finding]:
        findings: list[Finding] = []
        headers = {k.lower(): v for k, v in response.headers.items()}

        acao = headers.get("access-control-allow-origin", "")
        acac = headers.get("access-control-allow-credentials", "").lower()

        if not acao:
            return findings  # No CORS headers — not necessarily a finding

        # Wildcard origin
        if acao.strip() == "*":
            if acac == "true":
                findings.append(Finding(
                    title="CORS: Wildcard Origin with Credentials",
                    severity=Severity.HIGH,
                    confidence=95,
                    url=url,
                    check_id="header_cors_wildcard_creds",
                    description=(
                        "Access-Control-Allow-Origin is set to '*' with "
                        "Access-Control-Allow-Credentials: true. This is a critical "
                        "CORS misconfiguration (browsers block this, but it signals intent issues)."
                    ),
                    evidence=f"ACAO: {acao}, ACAC: {acac}",
                    remediation="Never combine wildcard origin with credentials. Validate specific origins.",
                    raw_headers=dict(response.headers),
                ))
            else:
                findings.append(Finding(
                    title="CORS: Wildcard Origin (*)",
                    severity=Severity.LOW,
                    confidence=70,
                    url=url,
                    check_id="header_cors_wildcard",
                    description="Access-Control-Allow-Origin is set to wildcard. Any site can make cross-origin requests.",
                    evidence=f"Access-Control-Allow-Origin: {acao}",
                    remediation="Restrict to specific trusted origins instead of wildcard.",
                    raw_headers=dict(response.headers),
                ))

        # Null origin
        if acao.strip().lower() == "null":
            findings.append(Finding(
                title="CORS: Null Origin Allowed",
                severity=Severity.MEDIUM,
                confidence=85,
                url=url,
                check_id="header_cors_null",
                description=(
                    "Access-Control-Allow-Origin allows 'null' origin. "
                    "Sandboxed iframes and data: URIs send null origin — exploitable for CORS bypass."
                ),
                evidence=f"Access-Control-Allow-Origin: {acao}",
                remediation="Do not whitelist null origin.",
                raw_headers=dict(response.headers),
            ))

        # Check exposed headers
        aceh = headers.get("access-control-expose-headers", "")
        if aceh and "*" in aceh:
            findings.append(Finding(
                title="CORS: All Headers Exposed",
                severity=Severity.LOW,
                confidence=65,
                url=url,
                check_id="header_cors_expose_all",
                description="All response headers are exposed to cross-origin requests.",
                evidence=f"Access-Control-Expose-Headers: {aceh}",
                remediation="Restrict exposed headers to only those needed by the client.",
                raw_headers=dict(response.headers),
            ))

        # Check allowed methods
        acam = headers.get("access-control-allow-methods", "")
        dangerous_methods = {"PUT", "DELETE", "PATCH"}
        if acam:
            methods = {m.strip().upper() for m in acam.split(",")}
            overlap = methods & dangerous_methods
            if overlap and acac == "true":
                findings.append(Finding(
                    title=f"CORS: Dangerous Methods Allowed with Credentials ({', '.join(overlap)})",
                    severity=Severity.MEDIUM,
                    confidence=75,
                    url=url,
                    check_id="header_cors_dangerous_methods",
                    description=f"CORS allows {', '.join(overlap)} methods with credentials.",
                    evidence=f"ACAM: {acam}, ACAC: {acac}",
                    remediation="Restrict allowed methods to only those required.",
                    raw_headers=dict(response.headers),
                ))

        return findings
