"""Password Reset Username Enumeration.

Tests if the password reset page reveals whether an account exists.
"""

from __future__ import annotations

from arjun.checks.auth.base import BaseAuthCheck, AuthContext
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Transport, Response


class ResetUsernameEnumCheck(BaseAuthCheck):
    check_id = "auth_reset_username_enum"
    name = "Password Reset Username Enumeration"

    async def run(self, target, transport, config, responses, endpoints, auth_ctx=None):
        findings = []
        if not auth_ctx or not auth_ctx.reset_url:
            return findings

        reset_url = auth_ctx.reset_url
        creds = config.checks.credentials

        valid_email = creds.username or "admin@example.com"
        invalid_email = "arjun_nonexistent_xz9q2k@example.com"

        try:
            resp_valid = await transport.post(
                reset_url,
                data=f"email={valid_email}&{creds.username_field}={valid_email}",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )

            resp_invalid = await transport.post(
                reset_url,
                data=f"email={invalid_email}&{creds.username_field}={invalid_email}",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )

            enumerable = False
            evidence_parts = []

            if resp_valid.status_code != resp_invalid.status_code:
                enumerable = True
                evidence_parts.append(
                    f"Status codes differ: valid={resp_valid.status_code}, "
                    f"invalid={resp_invalid.status_code}"
                )

            len_diff = abs(len(resp_valid.body) - len(resp_invalid.body))
            if len_diff > 30:
                enumerable = True
                evidence_parts.append(f"Response length difference: {len_diff} bytes")

            valid_lower = resp_valid.body.lower()
            invalid_lower = resp_invalid.body.lower()

            valid_indicators = [
                "email has been sent", "reset link", "check your email",
                "instructions sent",
            ]
            invalid_indicators = [
                "not found", "does not exist", "no account", "not registered",
                "unknown", "invalid email",
            ]

            for phrase in valid_indicators:
                if phrase in valid_lower and phrase not in invalid_lower:
                    enumerable = True
                    evidence_parts.append(f"Valid: '{phrase}' present")
                    break

            for phrase in invalid_indicators:
                if phrase in invalid_lower and phrase not in valid_lower:
                    enumerable = True
                    evidence_parts.append(f"Invalid: '{phrase}' present")
                    break

            if enumerable:
                findings.append(Finding(
                    title="Password Reset Username/Email Enumeration",
                    severity=Severity.MEDIUM,
                    confidence=80,
                    url=reset_url,
                    check_id="auth_reset_username_enum",
                    category="auth",
                    description=(
                        "The password reset page reveals whether an account exists "
                        "through different responses for valid vs invalid users."
                    ),
                    evidence="; ".join(evidence_parts),
                    remediation=(
                        "Always show a generic message like 'If an account with that email "
                        "exists, we have sent a password reset link.' regardless of whether "
                        "the account exists."
                    ),
                ))

        except Exception:
            pass

        return findings
