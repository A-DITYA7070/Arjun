"""Permissions-Policy (formerly Feature-Policy) header analysis."""

from __future__ import annotations

from arjun.checks.base import BaseCheck
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Response

SENSITIVE_FEATURES = [
    "camera", "microphone", "geolocation", "payment",
    "usb", "magnetometer", "gyroscope", "accelerometer",
]


class PermissionsPolicyCheck(BaseCheck):
    check_id = "header_permissions_policy"
    name = "Permissions-Policy"
    category = "headers"

    async def run(self, url: str, response: Response) -> list[Finding]:
        findings: list[Finding] = []
        headers = {k.lower(): v for k, v in response.headers.items()}

        pp = headers.get("permissions-policy", "")
        fp = headers.get("feature-policy", "")  # Deprecated predecessor

        if not pp and not fp:
            findings.append(Finding(
                title="Missing Permissions-Policy Header",
                severity=Severity.LOW,
                confidence=70,
                url=url,
                check_id="header_permissions_policy_missing",
                description=(
                    "Permissions-Policy is not set. Browser features like camera, "
                    "microphone, and geolocation are available to embedded content."
                ),
                evidence="Header not present",
                remediation=(
                    "Add Permissions-Policy to restrict features. Example: "
                    "Permissions-Policy: camera=(), microphone=(), geolocation=()"
                ),
                raw_headers=dict(response.headers),
            ))
            return findings

        if fp and not pp:
            findings.append(Finding(
                title="Using Deprecated Feature-Policy Instead of Permissions-Policy",
                severity=Severity.INFO,
                confidence=80,
                url=url,
                check_id="header_permissions_policy_deprecated",
                description="Feature-Policy is deprecated. Use Permissions-Policy instead.",
                evidence=f"Feature-Policy: {fp[:200]}",
                remediation="Migrate from Feature-Policy to Permissions-Policy header.",
                raw_headers=dict(response.headers),
            ))

        # Check if sensitive features are unrestricted in Permissions-Policy
        if pp:
            policy_lower = pp.lower()
            for feature in SENSITIVE_FEATURES:
                # Feature is unrestricted if set to * or not mentioned
                if f"{feature}=*" in policy_lower:
                    findings.append(Finding(
                        title=f"Permissions-Policy: {feature} Unrestricted",
                        severity=Severity.LOW,
                        confidence=65,
                        url=url,
                        check_id=f"header_permissions_policy_{feature}_open",
                        description=f"The {feature} feature is allowed for all origins.",
                        evidence=f"Permissions-Policy contains: {feature}=*",
                        remediation=f"Restrict {feature} to self only: {feature}=(self)",
                        raw_headers=dict(response.headers),
                    ))

        return findings
