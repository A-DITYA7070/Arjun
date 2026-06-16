"""Login Page Username Enumeration.

Tests if the login page reveals whether a username/email exists
through different error messages or response differences.
"""

from __future__ import annotations

from arjun.checks.auth.base import BaseAuthCheck, AuthContext
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Transport, Response


class LoginUsernameEnumCheck(BaseAuthCheck):
    check_id = "auth_login_username_enum"
    name = "Login Page Username Enumeration"

    async def run(self, target, transport, config, responses, endpoints, auth_ctx=None):
        findings = []
        if not auth_ctx or not auth_ctx.login_url:
            return findings

        login_url = auth_ctx.login_url
        creds = config.checks.credentials

        valid_user = creds.username or "admin"
        invalid_user = "arjun_nonexistent_user_xz9q2k"

        try:
            resp_valid = await transport.post(
                login_url,
                data=(
                    f"{creds.username_field}={valid_user}&"
                    f"{creds.password_field}=definitely_wrong_password"
                ),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )

            resp_invalid = await transport.post(
                login_url,
                data=(
                    f"{creds.username_field}={invalid_user}&"
                    f"{creds.password_field}=definitely_wrong_password"
                ),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )

            enumerable = False
            evidence_parts = []

            if resp_valid.status_code != resp_invalid.status_code:
                enumerable = True
                evidence_parts.append(
                    f"Different status codes: valid={resp_valid.status_code}, "
                    f"invalid={resp_invalid.status_code}"
                )

            len_diff = abs(len(resp_valid.body) - len(resp_invalid.body))
            if len_diff > 50:
                enumerable = True
                evidence_parts.append(
                    f"Response length difference: {len_diff} bytes "
                    f"(valid={len(resp_valid.body)}, invalid={len(resp_invalid.body)})"
                )

            valid_lower = resp_valid.body.lower()
            invalid_lower = resp_invalid.body.lower()

            enum_phrases_valid = [
                "incorrect password", "wrong password", "invalid password",
                "password is incorrect", "password does not match",
            ]
            enum_phrases_invalid = [
                "user not found", "account not found", "no account",
                "does not exist", "not registered", "unknown user",
                "invalid username", "username not found",
            ]

            for phrase in enum_phrases_valid:
                if phrase in valid_lower and phrase not in invalid_lower:
                    enumerable = True
                    evidence_parts.append(f"Valid user response contains: '{phrase}'")
                    break

            for phrase in enum_phrases_invalid:
                if phrase in invalid_lower and phrase not in valid_lower:
                    enumerable = True
                    evidence_parts.append(f"Invalid user response contains: '{phrase}'")
                    break

            time_diff = abs(resp_valid.elapsed_ms - resp_invalid.elapsed_ms)
            if time_diff > 200:
                evidence_parts.append(
                    f"Response time difference: {time_diff:.0f}ms "
                    f"(valid={resp_valid.elapsed_ms:.0f}ms, invalid={resp_invalid.elapsed_ms:.0f}ms)"
                )
                if time_diff > 500:
                    enumerable = True

            if enumerable:
                findings.append(Finding(
                    title="Login Page Username Enumeration",
                    severity=Severity.MEDIUM,
                    confidence=80,
                    url=login_url,
                    check_id="auth_login_username_enum",
                    category="auth",
                    description=(
                        "The login page reveals whether a username exists through different "
                        "error messages, response lengths, or timing differences. Attackers "
                        "can enumerate valid usernames for targeted attacks."
                    ),
                    evidence="; ".join(evidence_parts),
                    remediation=(
                        "Use generic error messages like 'Invalid username or password' "
                        "for both cases. Ensure consistent response times regardless of "
                        "whether the account exists."
                    ),
                ))

        except Exception:
            pass

        return findings
