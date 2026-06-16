"""Weak Password Policy.

Tests if the application enforces a strong password policy by attempting
to set weak passwords via change or registration endpoints.
"""

from __future__ import annotations

from arjun.checks.auth.base import BaseAuthCheck, AuthContext
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Transport, Response

WEAK_PASSWORDS = [
    "123456",           # Common
    "password",         # Dictionary word
    "abcdef",           # Sequential
    "aaaaaa",           # Repeated chars
    "abc",              # Too short
    "Pass1",            # Short with complexity
    "test",             # Common test password
    "12345678",         # Numbers only
]


class WeakPasswordPolicyCheck(BaseAuthCheck):
    check_id = "auth_weak_password_policy"
    name = "Weak Password Policy"
    requires_auth = True  # Needs session to test password change

    async def run(self, target, transport, config, responses, endpoints, auth_ctx=None):
        findings = []
        if not auth_ctx:
            return findings

        creds = config.checks.credentials
        auth_headers = self._get_auth_headers(creds)

        # Use change_password or register endpoint from context
        change_url = auth_ctx.change_password_url
        register_url = auth_ctx.register_url

        test_url = change_url or register_url
        if not test_url:
            return findings

        accepted_weak = []

        for weak_pass in WEAK_PASSWORDS:
            try:
                if change_url and auth_headers:
                    payloads = [
                        {
                            "current_password": creds.password or "dummy",
                            "new_password": weak_pass,
                            "confirm_password": weak_pass,
                        },
                        {
                            "oldPassword": creds.password or "dummy",
                            "newPassword": weak_pass,
                            "confirmPassword": weak_pass,
                        },
                    ]
                    for payload in payloads:
                        resp = await transport.post(
                            change_url,
                            json_data=payload,
                            headers={**auth_headers, "Content-Type": "application/json"},
                        )
                        if resp.status_code in (200, 201, 204):
                            body_lower = resp.body.lower()
                            if "success" in body_lower or "changed" in body_lower:
                                accepted_weak.append(weak_pass)
                                break
                            if "error" not in body_lower and "invalid" not in body_lower:
                                accepted_weak.append(weak_pass)
                                break

                elif register_url:
                    payload = {
                        creds.username_field: f"weaktest_{weak_pass}@test.com",
                        creds.password_field: weak_pass,
                        "email": f"weaktest_{weak_pass}@test.com",
                    }
                    resp = await transport.post(
                        register_url,
                        json_data=payload,
                        headers={"Content-Type": "application/json"},
                    )
                    if resp.status_code in (200, 201):
                        body_lower = resp.body.lower()
                        if "password" not in body_lower or "weak" not in body_lower:
                            accepted_weak.append(weak_pass)

            except Exception:
                continue

        if accepted_weak:
            findings.append(Finding(
                title="Weak Password Policy",
                severity=Severity.MEDIUM,
                confidence=80,
                url=test_url,
                check_id="auth_weak_password_policy",
                category="auth",
                description=(
                    "The application accepts weak passwords that do not meet security "
                    "requirements. Weak passwords are vulnerable to brute-force and "
                    "dictionary attacks."
                ),
                evidence=(
                    f"Weak passwords accepted: {', '.join(accepted_weak[:5])}\n"
                    f"Tested via: {test_url}"
                ),
                remediation=(
                    "Enforce a strong password policy: minimum 8 characters, "
                    "require uppercase, lowercase, numbers, and special characters. "
                    "Check against common password lists (e.g., HaveIBeenPwned API)."
                ),
            ))

        return findings
