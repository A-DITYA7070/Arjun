"""No Logout Functionality.

Checks if the application provides a logout mechanism and if it
properly invalidates the session upon logout.
"""

from __future__ import annotations

from arjun.checks.auth.base import BaseAuthCheck, AuthContext
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Transport, Response


class NoLogoutCheck(BaseAuthCheck):
    check_id = "auth_no_logout"
    name = "No Logout Functionality"

    async def run(self, target, transport, config, responses, endpoints, auth_ctx=None):
        findings = []
        if not auth_ctx or not auth_ctx.has_login:
            return findings  # Only check if app has auth

        creds = config.checks.credentials
        auth_headers = self._get_auth_headers(creds)
        logout_url = auth_ctx.logout_url

        if not logout_url:
            # No logout endpoint found in any discovered page
            findings.append(Finding(
                title="No Logout Functionality Found",
                severity=Severity.MEDIUM,
                confidence=70,
                url=target,
                check_id="auth_no_logout",
                category="auth",
                description=(
                    "No logout endpoint or logout link was found in the application. "
                    "Without logout functionality, users cannot terminate their sessions, "
                    "increasing the risk of session hijacking."
                ),
                evidence=(
                    f"Searched {len(endpoints)} discovered endpoints and HTML responses. "
                    "No logout link or endpoint found."
                ),
                remediation=(
                    "Implement a logout endpoint that invalidates the session "
                    "server-side and clears session cookies."
                ),
            ))
            return findings

        # If we have a logout endpoint AND auth headers, test session invalidation
        if auth_headers:
            try:
                protected_url = None
                for ep in endpoints:
                    if any(kw in ep.lower() for kw in ["dashboard", "profile", "account", "api"]):
                        protected_url = ep
                        break
                protected_url = protected_url or target

                resp_before = await transport.get(protected_url, headers=auth_headers)
                await transport.post(logout_url, headers=auth_headers)
                resp_after = await transport.get(protected_url, headers=auth_headers)

                if resp_after.status_code == resp_before.status_code and resp_before.status_code in (200, 201):
                    if resp_after.status_code not in (401, 403, 302, 301):
                        findings.append(Finding(
                            title="Session Not Invalidated After Logout",
                            severity=Severity.HIGH,
                            confidence=75,
                            url=logout_url,
                            check_id="auth_session_not_invalidated",
                            category="auth",
                            description=(
                                "After logging out, the previous session token still grants "
                                "access to protected resources. Sessions are not properly "
                                "invalidated server-side."
                            ),
                            evidence=(
                                f"Before logout: {resp_before.status_code}, "
                                f"After logout: {resp_after.status_code} (same auth headers)"
                            ),
                            remediation=(
                                "Invalidate session tokens server-side upon logout. "
                                "Clear all session cookies and tokens."
                            ),
                        ))
            except Exception:
                pass

        return findings
