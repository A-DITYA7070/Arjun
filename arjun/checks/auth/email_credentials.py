"""Application Emails Credentials.

Checks if the application indicates it sends credentials (password) via email,
such as during registration or password reset.
"""

from __future__ import annotations

from arjun.checks.auth.base import BaseAuthCheck, AuthContext
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Transport, Response

EMAIL_CRED_INDICATORS = [
    "password has been sent",
    "password has been emailed",
    "credentials have been sent",
    "credentials have been emailed",
    "password sent to your email",
    "login details have been sent",
    "your password is:",
    "temporary password",
    "password will be sent",
    "we have sent your password",
    "check your email for your password",
    "your new password has been",
    "plain text password",
]


class EmailCredentialsCheck(BaseAuthCheck):
    check_id = "auth_email_credentials"
    name = "Application Emails Credentials"

    async def run(self, target, transport, config, responses, endpoints, auth_ctx=None):
        findings = []
        if not auth_ctx:
            return findings

        creds = config.checks.credentials

        urls_to_check = []
        if auth_ctx.register_url:
            urls_to_check.append(("registration", auth_ctx.register_url))
        if auth_ctx.reset_url:
            urls_to_check.append(("password reset", auth_ctx.reset_url))

        if not urls_to_check:
            return findings

        for context, url in urls_to_check:
            try:
                resp = await transport.get(url)
                body_lower = resp.body.lower()

                for indicator in EMAIL_CRED_INDICATORS:
                    if indicator in body_lower:
                        findings.append(Finding(
                            title=f"Application May Email Credentials ({context})",
                            severity=Severity.MEDIUM,
                            confidence=70,
                            url=url,
                            check_id="auth_email_credentials",
                            category="auth",
                            description=(
                                f"The {context} page contains text suggesting the application "
                                f"sends passwords via email in plaintext. Emailing credentials "
                                f"is insecure as email is not encrypted end-to-end."
                            ),
                            evidence=f"Found indicator: '{indicator}' on {url}",
                            remediation=(
                                "Never send passwords via email. Use password reset links "
                                "with time-limited tokens instead. For registration, require "
                                "the user to set their own password."
                            ),
                        ))
                        break

                # Also try submitting to check response
                if context == "password reset" and creds.username:
                    resp2 = await transport.post(
                        url,
                        data=f"email={creds.username}&{creds.username_field}={creds.username}",
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                    )
                    body2 = resp2.body.lower()
                    for indicator in EMAIL_CRED_INDICATORS:
                        if indicator in body2:
                            findings.append(Finding(
                                title="Password Reset Emails Credentials in Plaintext",
                                severity=Severity.HIGH,
                                confidence=80,
                                url=url,
                                check_id="auth_email_credentials_reset",
                                category="auth",
                                description=(
                                    "Password reset response indicates credentials are sent "
                                    "via email in plaintext."
                                ),
                                evidence=f"POST response contains: '{indicator}'",
                                remediation=(
                                    "Send a password reset link with a time-limited token, "
                                    "not the actual password."
                                ),
                            ))
                            break

            except Exception:
                continue

        return findings
