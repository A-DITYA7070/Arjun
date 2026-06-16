"""Insecure Password Reset.

Tests for weaknesses in the password reset mechanism:
- Host header injection in reset emails
- Reset via GET (token in URL/referrer)
- No rate limiting on reset
"""

from __future__ import annotations

from arjun.checks.auth.base import BaseAuthCheck, AuthContext
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Transport, Response


class InsecurePasswordResetCheck(BaseAuthCheck):
    check_id = "auth_insecure_password_reset"
    name = "Insecure Password Reset"

    async def run(self, target, transport, config, responses, endpoints, auth_ctx=None):
        findings = []
        if not auth_ctx or not auth_ctx.reset_url:
            return findings  # No verified reset page — skip

        reset_url = auth_ctx.reset_url
        creds = config.checks.credentials
        test_email = creds.username or "test@example.com"

        # Test 1: Host header injection
        try:
            resp = await transport.post(
                reset_url,
                data=f"email={test_email}&{creds.username_field}={test_email}",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Host": "evil-arjun-test.com",
                    "X-Forwarded-Host": "evil-arjun-test.com",
                },
            )

            if resp.status_code in (200, 201, 302):
                body_lower = resp.body.lower()
                if "evil-arjun-test.com" in body_lower:
                    findings.append(Finding(
                        title="Password Reset Host Header Injection",
                        severity=Severity.HIGH,
                        confidence=90,
                        url=reset_url,
                        check_id="auth_reset_host_injection",
                        category="auth",
                        description=(
                            "The password reset mechanism is vulnerable to Host header "
                            "injection. An attacker can manipulate the Host header to make "
                            "the reset link point to a malicious domain, stealing the token."
                        ),
                        evidence="Response contains injected host: evil-arjun-test.com",
                        remediation=(
                            "Always use a hardcoded/configured base URL for reset links. "
                            "Never derive the URL from the Host header."
                        ),
                    ))
        except Exception:
            pass

        # Test 2: Reset link via GET method (token in URL)
        try:
            resp_get = await transport.get(reset_url)
            if resp_get.status_code in (200, 301, 302):
                body_lower = resp_get.body.lower()
                if 'method="get"' in body_lower or 'method=\'get\'' in body_lower:
                    findings.append(Finding(
                        title="Password Reset Form Uses GET Method",
                        severity=Severity.MEDIUM,
                        confidence=75,
                        url=reset_url,
                        check_id="auth_reset_get_method",
                        category="auth",
                        description=(
                            "The password reset form uses GET method, which puts tokens "
                            "and data in the URL. This exposes them in browser history, "
                            "server logs, and Referrer headers."
                        ),
                        evidence="Reset form uses method=GET",
                        remediation="Use POST method for password reset forms.",
                    ))
        except Exception:
            pass

        # Test 3: No rate limiting on password reset
        try:
            statuses = []
            for i in range(8):
                resp = await transport.post(
                    reset_url,
                    data=f"email={test_email}&{creds.username_field}={test_email}",
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
                statuses.append(resp.status_code)
                if resp.status_code == 429:
                    break

            if 429 not in statuses and len(statuses) >= 8:
                findings.append(Finding(
                    title="No Rate Limiting on Password Reset",
                    severity=Severity.MEDIUM,
                    confidence=75,
                    url=reset_url,
                    check_id="auth_reset_no_rate_limit",
                    category="auth",
                    description=(
                        "The password reset endpoint has no rate limiting. "
                        "An attacker could flood a user's email with reset requests "
                        "or brute-force short reset tokens."
                    ),
                    evidence=f"Sent {len(statuses)} reset requests without being rate-limited",
                    remediation=(
                        "Implement rate limiting on the password reset endpoint. "
                        "Limit to 3-5 requests per email per hour."
                    ),
                ))
        except Exception:
            pass

        return findings
