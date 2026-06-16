"""Cookie security flags analysis."""

from __future__ import annotations

from arjun.checks.base import BaseCheck
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Response


class CookieFlagsCheck(BaseCheck):
    check_id = "header_cookie_flags"
    name = "Cookie Security Flags"
    category = "headers"

    async def run(self, url: str, response: Response) -> list[Finding]:
        findings: list[Finding] = []
        headers = {k.lower(): v for k, v in response.headers.items()}

        # Get all Set-Cookie headers
        set_cookies: list[str] = []
        for key, val in response.headers.items():
            if key.lower() == "set-cookie":
                set_cookies.append(val)

        if not set_cookies:
            return findings

        for cookie_str in set_cookies:
            parts = cookie_str.split(";")
            cookie_name = parts[0].split("=")[0].strip() if parts else "unknown"
            flags_lower = cookie_str.lower()

            # Session-like cookie names
            is_session = any(
                kw in cookie_name.lower()
                for kw in ["session", "sid", "token", "auth", "jwt", "csrf"]
            )

            # Missing Secure flag
            if "secure" not in flags_lower and url.startswith("https://"):
                findings.append(Finding(
                    title=f"Cookie '{cookie_name}' Missing Secure Flag",
                    severity=Severity.MEDIUM if is_session else Severity.LOW,
                    confidence=90,
                    url=url,
                    check_id="header_cookie_no_secure",
                    description=f"Cookie '{cookie_name}' can be sent over unencrypted HTTP connections.",
                    evidence=f"Set-Cookie: {cookie_str[:200]}",
                    remediation="Add the Secure flag to this cookie.",
                    raw_headers=dict(response.headers),
                ))

            # Missing HttpOnly flag
            if "httponly" not in flags_lower:
                findings.append(Finding(
                    title=f"Cookie '{cookie_name}' Missing HttpOnly Flag",
                    severity=Severity.MEDIUM if is_session else Severity.LOW,
                    confidence=85,
                    url=url,
                    check_id="header_cookie_no_httponly",
                    description=f"Cookie '{cookie_name}' is accessible via JavaScript (document.cookie).",
                    evidence=f"Set-Cookie: {cookie_str[:200]}",
                    remediation="Add the HttpOnly flag to prevent JavaScript access.",
                    raw_headers=dict(response.headers),
                ))

            # Missing SameSite attribute
            if "samesite" not in flags_lower:
                findings.append(Finding(
                    title=f"Cookie '{cookie_name}' Missing SameSite Attribute",
                    severity=Severity.LOW,
                    confidence=75,
                    url=url,
                    check_id="header_cookie_no_samesite",
                    description=f"Cookie '{cookie_name}' has no SameSite attribute, defaulting to Lax.",
                    evidence=f"Set-Cookie: {cookie_str[:200]}",
                    remediation="Add SameSite=Strict or SameSite=Lax.",
                    raw_headers=dict(response.headers),
                ))

            # SameSite=None without Secure
            if "samesite=none" in flags_lower and "secure" not in flags_lower:
                findings.append(Finding(
                    title=f"Cookie '{cookie_name}' SameSite=None Without Secure",
                    severity=Severity.MEDIUM,
                    confidence=90,
                    url=url,
                    check_id="header_cookie_samesite_none_no_secure",
                    description="SameSite=None requires the Secure flag. Cookie may be rejected by browsers.",
                    evidence=f"Set-Cookie: {cookie_str[:200]}",
                    remediation="Add Secure flag when using SameSite=None.",
                    raw_headers=dict(response.headers),
                ))

        return findings
