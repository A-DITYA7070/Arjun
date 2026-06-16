"""Bypass of Multi-Factor Authentication.

Tests if MFA can be bypassed by:
- Directly accessing post-auth pages after first factor
- Manipulating MFA step parameters
- Reusing old MFA codes
- Skipping the MFA verification request
"""

from __future__ import annotations

from arjun.checks.auth.base import BaseAuthCheck, AuthContext
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Transport, Response

POST_AUTH_KEYWORDS = [
    "dashboard", "home", "profile", "account",
    "main", "portal", "app", "welcome",
]


class MFABypassCheck(BaseAuthCheck):
    check_id = "auth_mfa_bypass"
    name = "MFA Bypass"
    requires_auth = True  # Needs valid username/password for first-factor login

    async def run(self, target, transport, config, responses, endpoints, auth_ctx=None):
        findings = []
        if not auth_ctx or not auth_ctx.login_url:
            return findings

        creds = config.checks.credentials
        login_url = auth_ctx.login_url

        if not creds.username:
            return findings

        try:
            # Step 1: Login with valid credentials (first factor)
            login_resp = await transport.post(
                login_url,
                data=(
                    f"{creds.username_field}={creds.username}&"
                    f"{creds.password_field}={creds.password}"
                ),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )

            login_cookies = login_resp.cookies
            login_headers_with_cookies = {}
            if login_cookies:
                cookie_str = "; ".join(f"{k}={v}" for k, v in login_cookies.items())
                login_headers_with_cookies["Cookie"] = cookie_str

            # Step 2: Try to skip MFA and access protected pages directly
            for ep in endpoints:
                ep_lower = ep.lower()
                for kw in POST_AUTH_KEYWORDS:
                    if kw in ep_lower:
                        try:
                            resp = await transport.get(
                                ep, headers=login_headers_with_cookies
                            )
                            if resp.status_code in (200, 201):
                                body_lower = resp.body.lower()
                                is_mfa_page = any(w in body_lower for w in [
                                    "otp", "mfa", "two-factor", "2fa", "verification code",
                                    "authenticator", "verify your identity",
                                ])
                                is_login_page = any(w in body_lower for w in [
                                    "login", "sign in", "authenticate",
                                ])
                                if not is_mfa_page and not is_login_page:
                                    findings.append(Finding(
                                        title="Potential MFA Bypass - Direct Access After First Factor",
                                        severity=Severity.CRITICAL,
                                        confidence=65,
                                        url=ep,
                                        check_id="auth_mfa_bypass",
                                        category="auth",
                                        description=(
                                            "After completing only the first authentication factor "
                                            "(username/password), it was possible to access protected "
                                            "resources without completing MFA verification."
                                        ),
                                        evidence=(
                                            f"After login POST to {login_url}, "
                                            f"directly accessed {ep} (status: {resp.status_code}) "
                                            f"without completing MFA step"
                                        ),
                                        remediation=(
                                            "Ensure MFA completion is verified server-side before "
                                            "granting access to any protected resource. Use a "
                                            "session flag that is only set after MFA completion."
                                        ),
                                    ))
                                    break
                        except Exception:
                            continue
                        break

            # Step 3: If MFA URL is known, try invalid/empty OTP
            mfa_url = auth_ctx.mfa_url
            if mfa_url:
                invalid_otps = ["000000", "123456", "", "111111"]
                for otp in invalid_otps:
                    try:
                        resp = await transport.post(
                            mfa_url,
                            data=f"otp={otp}&code={otp}&token={otp}",
                            headers={
                                "Content-Type": "application/x-www-form-urlencoded",
                                **login_headers_with_cookies,
                            },
                        )
                        if resp.status_code in (200, 302):
                            body_lower = resp.body.lower()
                            if any(w in body_lower for w in ["dashboard", "welcome", "success"]):
                                findings.append(Finding(
                                    title=f"MFA Bypass with Invalid OTP: {otp or '(empty)'}",
                                    severity=Severity.CRITICAL,
                                    confidence=85,
                                    url=mfa_url,
                                    check_id="auth_mfa_bypass_invalid_otp",
                                    category="auth",
                                    description=(
                                        f"MFA was bypassed using OTP value: '{otp or '(empty)'}'. "
                                        f"The server accepted an invalid MFA code."
                                    ),
                                    evidence=f"OTP '{otp}' accepted at {mfa_url}",
                                    remediation="Validate MFA codes strictly server-side.",
                                ))
                                break
                    except Exception:
                        continue

        except Exception:
            pass

        return findings
