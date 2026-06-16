"""Improper Restriction of Excessive Authentication Attempts.

Tests if the application locks accounts or implements progressive delays
after multiple failed login attempts.
"""

from __future__ import annotations

from arjun.checks.auth.base import BaseAuthCheck, AuthContext
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Transport, Response


class BruteForceLockoutCheck(BaseAuthCheck):
    check_id = "auth_brute_force_lockout"
    name = "Account Lockout / Brute Force Protection"

    async def run(self, target, transport, config, responses, endpoints, auth_ctx=None):
        findings = []
        if not auth_ctx or not auth_ctx.login_url:
            return findings

        login_url = auth_ctx.login_url
        creds = config.checks.credentials

        test_user = "brute_force_test_user_arjun"
        attempt_count = 10
        statuses = []
        response_times = []
        locked = False
        captcha_detected = False

        for i in range(attempt_count):
            try:
                resp = await transport.post(
                    login_url,
                    data=(
                        f"{creds.username_field}={test_user}&"
                        f"{creds.password_field}=wrong_password_{i}"
                    ),
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )

                statuses.append(resp.status_code)
                response_times.append(resp.elapsed_ms)

                body_lower = resp.body.lower()

                if resp.status_code == 429:
                    locked = True
                    break
                if any(w in body_lower for w in [
                    "locked", "blocked", "too many", "temporarily",
                    "try again later", "account disabled", "wait",
                ]):
                    locked = True
                    break
                if any(w in body_lower for w in [
                    "captcha", "recaptcha", "hcaptcha", "challenge",
                ]):
                    captcha_detected = True
                    break

            except Exception:
                break

        if not locked and not captcha_detected and len(statuses) >= attempt_count:
            has_delay = False
            if len(response_times) >= 5:
                avg_first = sum(response_times[:3]) / 3
                avg_last = sum(response_times[-3:]) / 3
                if avg_last > avg_first * 3:
                    has_delay = True

            if not has_delay:
                findings.append(Finding(
                    title="No Account Lockout After Multiple Failed Login Attempts",
                    severity=Severity.HIGH,
                    confidence=85,
                    url=login_url,
                    check_id="auth_brute_force_lockout",
                    category="auth",
                    description=(
                        f"Sent {attempt_count} failed login attempts without triggering "
                        f"account lockout, CAPTCHA, or progressive delays. "
                        f"This allows unrestricted brute-force attacks."
                    ),
                    evidence=(
                        f"Attempts: {attempt_count}, "
                        f"Status codes: {list(set(statuses))}, "
                        f"No lockout detected, "
                        f"Avg response time: first={sum(response_times[:3])/max(len(response_times[:3]),1):.0f}ms, "
                        f"last={sum(response_times[-3:])/max(len(response_times[-3:]),1):.0f}ms"
                    ),
                    remediation=(
                        "Implement account lockout after 5-10 failed attempts. "
                        "Use progressive delays or CAPTCHA. "
                        "Consider IP-based rate limiting alongside account lockout."
                    ),
                ))

        if captcha_detected:
            findings.append(Finding(
                title="CAPTCHA Detected on Login (Anti-Brute-Force)",
                severity=Severity.INFO,
                confidence=85,
                url=login_url,
                check_id="auth_brute_force_captcha",
                category="auth",
                description="CAPTCHA was triggered after failed login attempts.",
                evidence=f"CAPTCHA detected after {len(statuses)} attempts",
                remediation="Verify CAPTCHA cannot be bypassed.",
            ))

        return findings
