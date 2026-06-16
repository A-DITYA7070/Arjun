"""Referrer-Policy header analysis."""

from __future__ import annotations

from arjun.checks.base import BaseCheck
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Response

SECURE_POLICIES = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}

UNSAFE_POLICIES = {
    "unsafe-url": "Sends full URL as referrer to all origins — leaks paths and query params",
    "no-referrer-when-downgrade": "Sends full URL on same-protocol requests — default but not ideal",
}


class ReferrerPolicyCheck(BaseCheck):
    check_id = "header_referrer_policy"
    name = "Referrer-Policy"
    category = "headers"

    async def run(self, url: str, response: Response) -> list[Finding]:
        findings: list[Finding] = []
        headers = {k.lower(): v for k, v in response.headers.items()}

        rp = headers.get("referrer-policy", "")

        if not rp:
            findings.append(Finding(
                title="Missing Referrer-Policy Header",
                severity=Severity.LOW,
                confidence=75,
                url=url,
                check_id="header_referrer_policy_missing",
                description=(
                    "Referrer-Policy is not set. Browser defaults to "
                    "strict-origin-when-cross-origin, but explicit policy is recommended."
                ),
                evidence="Header not present",
                remediation="Add: Referrer-Policy: strict-origin-when-cross-origin",
                raw_headers=dict(response.headers),
            ))
            return findings

        policy = rp.strip().lower()

        if policy in UNSAFE_POLICIES:
            findings.append(Finding(
                title=f"Insecure Referrer-Policy: {policy}",
                severity=Severity.MEDIUM if policy == "unsafe-url" else Severity.LOW,
                confidence=85,
                url=url,
                check_id="header_referrer_policy_unsafe",
                description=UNSAFE_POLICIES[policy],
                evidence=f"Referrer-Policy: {rp}",
                remediation="Use: Referrer-Policy: strict-origin-when-cross-origin",
                raw_headers=dict(response.headers),
            ))

        return findings
