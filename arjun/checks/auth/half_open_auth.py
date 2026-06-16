"""Half-Open Authentication.

Tests if the application exposes functionality or data after partial
authentication (e.g., after entering username but before password,
or after first factor but before MFA).
"""

from __future__ import annotations

from arjun.checks.auth.base import BaseAuthCheck, AuthContext
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Transport, Response


class HalfOpenAuthCheck(BaseAuthCheck):
    check_id = "auth_half_open"
    name = "Half-Open Authentication"

    async def run(self, target, transport, config, responses, endpoints, auth_ctx=None):
        findings = []
        if not auth_ctx or not auth_ctx.login_url:
            return findings

        login_url = auth_ctx.login_url
        creds = config.checks.credentials

        # Test 1: Submit only username (no password)
        try:
            resp = await transport.post(
                login_url,
                data=f"{creds.username_field}={creds.username or 'admin'}",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )

            half_cookies = resp.cookies
            if half_cookies:
                half_headers = {
                    "Cookie": "; ".join(f"{k}={v}" for k, v in half_cookies.items())
                }

                for ep in endpoints:
                    ep_lower = ep.lower()
                    if any(kw in ep_lower for kw in [
                        "dashboard", "profile", "account", "api",
                        "settings", "admin", "data",
                    ]):
                        try:
                            resp2 = await transport.get(ep, headers=half_headers)
                            if resp2.status_code in (200, 201):
                                body_lower = resp2.body.lower()
                                if not any(w in body_lower for w in [
                                    "login", "sign in", "authenticate", "unauthorized",
                                ]):
                                    findings.append(Finding(
                                        title="Half-Open Authentication - Partial Access Granted",
                                        severity=Severity.HIGH,
                                        confidence=70,
                                        url=ep,
                                        check_id="auth_half_open",
                                        category="auth",
                                        description=(
                                            "After submitting only the username (without password), "
                                            "the server issued a session that grants partial access "
                                            "to protected resources."
                                        ),
                                        evidence=(
                                            f"POST {login_url} with only username, "
                                            f"then GET {ep} returned {resp2.status_code}"
                                        ),
                                        remediation=(
                                            "Do not issue any session or grant any access until "
                                            "all authentication factors are completed."
                                        ),
                                    ))
                                    break
                        except Exception:
                            continue

        except Exception:
            pass

        # Test 2: Submit with empty password
        try:
            resp = await transport.post(
                login_url,
                data=(
                    f"{creds.username_field}={creds.username or 'admin'}&"
                    f"{creds.password_field}="
                ),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )

            if resp.status_code in (200, 302):
                body_lower = resp.body.lower()
                if any(w in body_lower for w in [
                    "dashboard", "welcome", "success", "logged in",
                ]):
                    findings.append(Finding(
                        title="Authentication Bypass with Empty Password",
                        severity=Severity.CRITICAL,
                        confidence=90,
                        url=login_url,
                        check_id="auth_empty_password",
                        category="auth",
                        description="Login succeeded with an empty password.",
                        evidence=f"POST {login_url} with empty password returned {resp.status_code}",
                        remediation="Always validate that password is non-empty.",
                    ))

        except Exception:
            pass

        return findings
