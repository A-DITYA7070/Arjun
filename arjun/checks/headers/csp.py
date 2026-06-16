"""Content-Security-Policy header analysis."""

from __future__ import annotations

from arjun.checks.base import BaseCheck
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Response

UNSAFE_DIRECTIVES = {
    "unsafe-inline": "Allows inline scripts/styles — XSS risk",
    "unsafe-eval": "Allows eval() — code injection risk",
    "unsafe-hashes": "Allows specific inline event handlers",
}

DANGEROUS_SOURCES = {
    "*": "Wildcard allows loading from any origin",
    "data:": "Allows data: URIs — can bypass CSP for scripts",
    "blob:": "Allows blob: URIs",
    "http:": "Allows loading over insecure HTTP",
}


class CSPCheck(BaseCheck):
    check_id = "header_csp"
    name = "Content-Security-Policy"
    category = "headers"

    async def run(self, url: str, response: Response) -> list[Finding]:
        findings: list[Finding] = []
        headers = {k.lower(): v for k, v in response.headers.items()}

        csp = headers.get("content-security-policy", "")
        csp_ro = headers.get("content-security-policy-report-only", "")

        # Missing CSP entirely
        if not csp and not csp_ro:
            severity = Severity.MEDIUM if response.is_html else Severity.INFO
            findings.append(Finding(
                title="Missing Content-Security-Policy Header",
                severity=severity,
                confidence=85 if response.is_html else 40,
                url=url,
                check_id="header_csp_missing",
                description=(
                    "No Content-Security-Policy header is set. "
                    "This leaves the application vulnerable to XSS and data injection attacks."
                ),
                evidence="Header not present in response",
                remediation=(
                    "Implement a strict CSP. Start with: "
                    "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'"
                ),
                raw_headers=dict(response.headers),
            ))
            return findings

        # Report-only mode — not enforcing
        if not csp and csp_ro:
            findings.append(Finding(
                title="CSP in Report-Only Mode (Not Enforced)",
                severity=Severity.LOW,
                confidence=90,
                url=url,
                check_id="header_csp_report_only",
                description="CSP is set in report-only mode and is NOT being enforced.",
                evidence=f"Content-Security-Policy-Report-Only: {csp_ro[:200]}",
                remediation="Switch from Content-Security-Policy-Report-Only to Content-Security-Policy",
                raw_headers=dict(response.headers),
            ))

        policy = csp or csp_ro

        # Parse directives
        directives = {}
        for part in policy.split(";"):
            part = part.strip()
            if not part:
                continue
            tokens = part.split()
            if tokens:
                directives[tokens[0].lower()] = tokens[1:] if len(tokens) > 1 else []

        # Check for unsafe directives
        for directive, sources in directives.items():
            for source in sources:
                source_lower = source.lower().strip("'")
                if source_lower in UNSAFE_DIRECTIVES:
                    findings.append(Finding(
                        title=f"Insecure CSP: '{source_lower}' in {directive}",
                        severity=Severity.MEDIUM,
                        confidence=80,
                        url=url,
                        check_id="header_csp_unsafe",
                        description=UNSAFE_DIRECTIVES[source_lower],
                        evidence=f"{directive}: {' '.join(sources)}",
                        remediation=f"Remove '{source_lower}' from {directive} directive. Use nonces or hashes instead.",
                        raw_headers=dict(response.headers),
                    ))

                if source in DANGEROUS_SOURCES:
                    findings.append(Finding(
                        title=f"Insecure CSP: '{source}' source in {directive}",
                        severity=Severity.MEDIUM if source == "*" else Severity.LOW,
                        confidence=75,
                        url=url,
                        check_id="header_csp_dangerous_source",
                        description=DANGEROUS_SOURCES[source],
                        evidence=f"{directive}: {' '.join(sources)}",
                        remediation=f"Replace '{source}' with specific allowed origins.",
                        raw_headers=dict(response.headers),
                    ))

        # Missing default-src
        if "default-src" not in directives:
            findings.append(Finding(
                title="CSP Missing default-src Directive",
                severity=Severity.LOW,
                confidence=70,
                url=url,
                check_id="header_csp_no_default",
                description="CSP does not define a default-src fallback directive.",
                evidence=f"CSP: {policy[:200]}",
                remediation="Add default-src 'self' as a fallback directive.",
                raw_headers=dict(response.headers),
            ))

        return findings
