"""Lack of Multi-Factor Authentication.

Checks if the application offers MFA/2FA for user accounts.
Only runs if the app has a login page.
"""

from __future__ import annotations

from arjun.checks.auth.base import BaseAuthCheck, AuthContext
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Transport, Response

MFA_INDICATORS = [
    "two-factor", "2fa", "mfa", "multi-factor", "authenticator",
    "otp", "one-time", "verification code", "totp", "hotp",
    "google authenticator", "authy", "sms verification",
    "security key", "webauthn", "fido",
]


class LackOfMFACheck(BaseAuthCheck):
    check_id = "auth_lack_of_mfa"
    name = "Lack of Multi-Factor Authentication"

    async def run(self, target, transport, config, responses, endpoints, auth_ctx=None):
        findings = []
        if not auth_ctx or not auth_ctx.has_login:
            return findings  # No login page — can't judge MFA

        # Check 1: MFA endpoint already found during context building
        if auth_ctx.mfa_url:
            return findings  # MFA exists

        # Check 2: Look for MFA indicators in HTML responses
        mfa_in_html = False
        for url, resp in responses.items():
            if resp.is_html:
                body_lower = resp.body.lower()
                for indicator in MFA_INDICATORS:
                    if indicator in body_lower:
                        mfa_in_html = True
                        break
            if mfa_in_html:
                break

        if mfa_in_html:
            return findings  # MFA references exist

        # Check 3: Check settings/security pages for MFA setup
        creds = config.checks.credentials
        auth_headers = self._get_auth_headers(creds)
        settings_urls = [ep for ep in endpoints if any(
            kw in ep.lower() for kw in ["settings", "security", "account", "profile"]
        )]

        mfa_in_settings = False
        for url in settings_urls[:5]:
            try:
                resp = await transport.get(url, headers=auth_headers)
                if resp.status_code == 200:
                    body_lower = resp.body.lower()
                    for indicator in MFA_INDICATORS:
                        if indicator in body_lower:
                            mfa_in_settings = True
                            break
            except Exception:
                continue
            if mfa_in_settings:
                break

        if not mfa_in_settings:
            findings.append(Finding(
                title="Lack of Multi-Factor Authentication",
                severity=Severity.MEDIUM,
                confidence=65,
                url=target,
                check_id="auth_lack_of_mfa",
                category="auth",
                description=(
                    "No evidence of multi-factor authentication (MFA/2FA) was found in "
                    "the application. No MFA endpoints, no MFA-related UI elements, and "
                    "no MFA setup in account settings were detected."
                ),
                evidence=(
                    "MFA endpoint found: No, "
                    "MFA in HTML: No, "
                    "MFA in settings: No"
                ),
                remediation=(
                    "Implement MFA for all user accounts. Support TOTP-based authenticator "
                    "apps at minimum. Consider also supporting WebAuthn/FIDO2 security keys "
                    "and SMS/email as a fallback."
                ),
            ))

        return findings
