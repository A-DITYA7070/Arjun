"""Improper Control of Interaction Frequency (Anti-Automation).

Tests if the application has rate limiting or anti-automation controls
on the login endpoint.
"""

from __future__ import annotations

from arjun.checks.auth.base import BaseAuthCheck, AuthContext
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Transport, Response

RATE_LIMIT_HEADERS = [
    "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset",
    "x-rate-limit-limit", "x-rate-limit-remaining",
    "retry-after", "ratelimit-limit", "ratelimit-remaining",
]


class AntiAutomationCheck(BaseAuthCheck):
    check_id = "auth_anti_automation"
    name = "Anti-Automation / Rate Limiting"

    async def run(self, target, transport, config, responses, endpoints, auth_ctx=None):
        findings = []
        if not auth_ctx or not auth_ctx.login_url:
            return findings  # No verified login page — skip

        login_url = auth_ctx.login_url
        creds = config.checks.credentials

        # Send rapid requests to check for rate limiting
        request_count = 15
        statuses = []
        rate_limit_found = False

        for i in range(request_count):
            try:
                resp = await transport.post(
                    login_url,
                    data=f"{creds.username_field}=test_user_{i}&{creds.password_field}=wrong_password",
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )

                statuses.append(resp.status_code)

                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                for rl_header in RATE_LIMIT_HEADERS:
                    if rl_header in resp_headers:
                        rate_limit_found = True
                        break

                if resp.status_code == 429:
                    rate_limit_found = True
                    break

            except Exception:
                break

        if not rate_limit_found and len(statuses) >= request_count:
            findings.append(Finding(
                title="No Rate Limiting on Authentication Endpoint",
                severity=Severity.HIGH,
                confidence=80,
                url=login_url,
                check_id="auth_anti_automation",
                category="auth",
                description=(
                    f"Sent {len(statuses)} rapid requests to {login_url} without being "
                    f"rate-limited or blocked. No rate-limit headers detected. "
                    f"This allows automated brute-force and credential stuffing attacks."
                ),
                evidence=(
                    f"Requests sent: {len(statuses)}, "
                    f"Status codes: {list(set(statuses))}, "
                    f"No rate-limit headers found"
                ),
                remediation=(
                    "Implement rate limiting on authentication endpoints. "
                    "Use mechanisms like: token bucket, sliding window, or CAPTCHA after N failures. "
                    "Return 429 Too Many Requests with Retry-After header."
                ),
            ))
        elif rate_limit_found:
            findings.append(Finding(
                title="Rate Limiting Detected on Authentication Endpoint",
                severity=Severity.INFO,
                confidence=90,
                url=login_url,
                check_id="auth_anti_automation_present",
                category="auth",
                description="Rate limiting or anti-automation controls were detected.",
                evidence=f"429 or rate-limit headers found after {len(statuses)} requests",
                remediation="Verify rate limits are strict enough to prevent brute-force.",
            ))

        return findings
