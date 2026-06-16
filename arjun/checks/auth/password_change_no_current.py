"""Password Change Does Not Require Current Password.

Tests if password change functionality allows changing the password
without verifying the current/old password.
"""

from __future__ import annotations

from arjun.checks.auth.base import BaseAuthCheck, AuthContext
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Transport, Response


class PasswordChangeNoCurrentCheck(BaseAuthCheck):
    check_id = "auth_password_change_no_current"
    name = "Password Change Without Current Password"
    requires_auth = True  # Needs session/token to access change endpoint

    async def run(self, target, transport, config, responses, endpoints, auth_ctx=None):
        findings = []
        if not auth_ctx or not auth_ctx.change_password_url:
            return findings  # No password change page found

        change_url = auth_ctx.change_password_url
        creds = config.checks.credentials
        auth_headers = self._get_auth_headers(creds)
        if not auth_headers:
            return findings

        # Test 1: Try to access password change page/API
        try:
            resp = await transport.get(change_url, headers=auth_headers)
        except Exception:
            return findings

        if resp.status_code in (404, 405, 500, 502):
            return findings

        # Test 2: Attempt password change without current password
        payloads = [
            {"new_password": "NewTestP@ss123!", "confirm_password": "NewTestP@ss123!"},
            {"newPassword": "NewTestP@ss123!", "confirmPassword": "NewTestP@ss123!"},
            {"password": "NewTestP@ss123!", "password_confirmation": "NewTestP@ss123!"},
        ]

        for payload in payloads:
            try:
                resp = await transport.post(
                    change_url,
                    json_data=payload,
                    headers={**auth_headers, "Content-Type": "application/json"},
                )

                if resp.status_code in (200, 201, 204):
                    body_lower = resp.body.lower()
                    if any(w in body_lower for w in ["success", "changed", "updated"]):
                        findings.append(Finding(
                            title="Password Change Does Not Require Current Password",
                            severity=Severity.HIGH,
                            confidence=85,
                            url=change_url,
                            check_id="auth_password_change_no_current",
                            category="auth",
                            description=(
                                "The password change functionality does not require the user "
                                "to provide their current password. An attacker with a stolen "
                                "session could change the password and lock out the legitimate user."
                            ),
                            evidence=(
                                f"POST {change_url} with only new password fields "
                                f"returned {resp.status_code}. "
                                f"Response indicates success without current password."
                            ),
                            remediation=(
                                "Always require the current/old password when changing passwords. "
                                "This prevents session hijacking from leading to full account takeover."
                            ),
                        ))
                        break

                if resp.status_code in (400, 422):
                    body_lower = resp.body.lower()
                    if any(w in body_lower for w in [
                        "current password", "old password", "current_password",
                        "oldPassword", "existing password",
                    ]):
                        findings.append(Finding(
                            title="Password Change Correctly Requires Current Password",
                            severity=Severity.INFO,
                            confidence=90,
                            url=change_url,
                            check_id="auth_password_change_current_ok",
                            category="auth",
                            description="Password change correctly requires current password verification.",
                            evidence=f"Server returned {resp.status_code} requesting current password",
                            remediation="No action needed.",
                        ))
                        break

            except Exception:
                continue

        return findings
