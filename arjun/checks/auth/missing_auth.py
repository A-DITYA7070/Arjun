"""Missing Authentication.

Tests if protected resources/APIs can be accessed without authentication.
Only runs if the app actually has auth pages (login detected).
"""

from __future__ import annotations

from arjun.checks.auth.base import BaseAuthCheck, AuthContext
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Transport, Response

PROTECTED_KEYWORDS = [
    "admin", "dashboard", "profile", "account", "settings",
    "users", "api/v", "internal", "management", "config",
    "panel", "portal", "private", "secure", "billing",
    "payment", "orders", "data", "export", "reports",
]


class MissingAuthCheck(BaseAuthCheck):
    check_id = "auth_missing_auth"
    name = "Missing Authentication"

    async def run(self, target, transport, config, responses, endpoints, auth_ctx=None):
        findings = []
        if not auth_ctx or not auth_ctx.has_login:
            return findings  # App doesn't have login — can't test missing auth

        creds = config.checks.credentials
        auth_headers = self._get_auth_headers(creds)

        # Identify endpoints that should require auth
        protected_endpoints = list(auth_ctx.protected_urls)

        for ep in endpoints:
            ep_lower = ep.lower()
            # Skip the login/register/reset pages themselves
            if ep in (auth_ctx.login_url, auth_ctx.register_url,
                      auth_ctx.reset_url, auth_ctx.logout_url):
                continue
            for kw in PROTECTED_KEYWORDS:
                if kw in ep_lower and ep not in protected_endpoints:
                    protected_endpoints.append(ep)
                    break

        if not protected_endpoints:
            return findings

        for url in protected_endpoints[:20]:
            try:
                resp_noauth = await transport.get(url)

                if resp_noauth.status_code in (200, 201):
                    is_actually_protected = False
                    if auth_headers:
                        resp_auth = await transport.get(url, headers=auth_headers)
                        if resp_auth.status_code in (200, 201):
                            if abs(len(resp_noauth.body) - len(resp_auth.body)) < 100:
                                is_actually_protected = False
                            else:
                                is_actually_protected = True
                        else:
                            is_actually_protected = True
                    else:
                        is_actually_protected = True

                    if not is_actually_protected:
                        body_lower = resp_noauth.body.lower()
                        is_login_redirect = any(w in body_lower for w in [
                            "login", "sign in", "authenticate", "unauthorized",
                        ])
                        if not is_login_redirect:
                            findings.append(Finding(
                                title=f"Missing Authentication: {url}",
                                severity=Severity.HIGH,
                                confidence=70,
                                url=url,
                                check_id="auth_missing_auth",
                                category="auth",
                                description=(
                                    f"The endpoint {url} appears to contain sensitive content "
                                    f"but is accessible without authentication."
                                ),
                                evidence=(
                                    f"GET {url} without auth returned {resp_noauth.status_code}, "
                                    f"response length: {len(resp_noauth.body)} bytes"
                                ),
                                remediation=(
                                    "Implement authentication checks on all sensitive endpoints. "
                                    "Return 401 Unauthorized for unauthenticated requests."
                                ),
                            ))

                elif resp_noauth.status_code in (401, 403):
                    pass

            except Exception:
                continue

        return findings
