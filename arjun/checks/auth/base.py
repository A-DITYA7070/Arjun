"""Base class for authentication checks."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from arjun.core.config import ArjunConfig, AuthCredentials
from arjun.core.engine import Finding
from arjun.core.transport import Transport, Response


# ── Page-type indicators ──

AUTH_PAGE_INDICATORS = [
    'type="password"', "type='password'",
    'name="password"', "name='password'",
    'name="passwd"', 'name="pass"',
    'autocomplete="current-password"',
    "sign in", "log in",
    "forgot password", "reset password",
    "enter your password", "enter password",
    "username or email",
]

RESET_PAGE_INDICATORS = [
    "forgot password", "reset password", "recover password",
    "reset your password", "forgot your password",
    "password recovery", "account recovery",
    "enter your email", "send reset link",
    "reset link", "recovery email",
]

REGISTER_PAGE_INDICATORS = [
    "create account", "sign up", "register",
    "create your account", "join now",
    "confirm password", "repeat password",
    'autocomplete="new-password"',
]

LOGOUT_PAGE_INDICATORS = [
    "logout", "log out", "sign out", "signout",
    "log-out", "sign-out", "end session",
]

CHANGE_PASSWORD_INDICATORS = [
    "change password", "update password", "new password",
    "current password", "old password", "confirm password",
    'name="new_password"', 'name="newPassword"',
    'name="current_password"', 'name="oldPassword"',
]


@dataclass
class AuthContext:
    """Pre-identified auth-related pages from recon.

    Built ONCE after recon, then passed to all auth checks.
    Individual checks should use these — no guessing, no blind probing.
    """
    login_url: str = ""
    register_url: str = ""
    reset_url: str = ""
    logout_url: str = ""
    change_password_url: str = ""
    mfa_url: str = ""
    protected_urls: list[str] = field(default_factory=list)

    @property
    def has_login(self) -> bool:
        return bool(self.login_url)

    @property
    def has_any_auth_page(self) -> bool:
        return any([
            self.login_url, self.register_url, self.reset_url,
            self.logout_url, self.change_password_url, self.mfa_url,
        ])

    def summary(self) -> str:
        parts = []
        if self.login_url:
            parts.append(f"login={self.login_url}")
        if self.register_url:
            parts.append(f"register={self.register_url}")
        if self.reset_url:
            parts.append(f"reset={self.reset_url}")
        if self.logout_url:
            parts.append(f"logout={self.logout_url}")
        if self.change_password_url:
            parts.append(f"change_password={self.change_password_url}")
        if self.mfa_url:
            parts.append(f"mfa={self.mfa_url}")
        return ", ".join(parts) if parts else "none found"


async def build_auth_context(
    endpoints: list[str],
    responses: dict[str, Response],
    transport: Transport,
    creds: AuthCredentials,
) -> AuthContext:
    """Scan discovered endpoints to identify auth pages.

    Called ONCE after recon. Checks real page content — not just URL keywords.
    User-provided URLs (from CLI --login-url etc.) take priority.
    """
    ctx = AuthContext()

    # 1. User-provided URLs always win
    if creds.login_url:
        ctx.login_url = creds.login_url
    if getattr(creds, "register_url", ""):
        ctx.register_url = creds.register_url
    if creds.password_reset_url:
        ctx.reset_url = creds.password_reset_url
    if creds.logout_url:
        ctx.logout_url = creds.logout_url
    if creds.password_change_url:
        ctx.change_password_url = creds.password_change_url
    if creds.mfa_url:
        ctx.mfa_url = creds.mfa_url
    if creds.protected_urls:
        ctx.protected_urls = list(creds.protected_urls)

    # 2. Scan discovered endpoints by checking actual page content
    for url in endpoints:
        resp = responses.get(url)
        if not resp or not resp.is_html:
            continue
        if resp.status_code in (404, 410, 500, 502, 503):
            continue

        body_lower = resp.body.lower()
        path = urlparse(url).path.lower().rstrip("/")
        segments = [s for s in path.split("/") if s]

        # Login page detection
        if not ctx.login_url:
            if _is_page_type(body_lower, segments, AUTH_PAGE_INDICATORS,
                             ["login", "signin", "sign-in", "auth"]):
                ctx.login_url = url

        # Register page detection
        if not ctx.register_url:
            if _is_page_type(body_lower, segments, REGISTER_PAGE_INDICATORS,
                             ["register", "signup", "sign-up", "create-account"]):
                ctx.register_url = url

        # Reset page detection
        if not ctx.reset_url:
            if _is_page_type(body_lower, segments, RESET_PAGE_INDICATORS,
                             ["forgot-password", "password-reset", "forgot",
                              "recover", "reset-password"]):
                ctx.reset_url = url

        # Logout detection (from link text / URL)
        if not ctx.logout_url:
            if any(seg in ["logout", "sign-out", "signout", "logoff"] for seg in segments):
                ctx.logout_url = url
            elif any(ind in body_lower for ind in LOGOUT_PAGE_INDICATORS):
                # Check if this page has a logout LINK (not just the word)
                for link_kw in ["logout", "sign-out", "signout", "log-out"]:
                    if f'href="' in body_lower and link_kw in body_lower:
                        # Extract the actual logout URL from the page
                        import re
                        pattern = rf'href=["\']([^"\']*{link_kw}[^"\']*)["\']'
                        match = re.search(pattern, resp.body, re.IGNORECASE)
                        if match:
                            from urllib.parse import urljoin
                            ctx.logout_url = urljoin(url, match.group(1))
                        break

        # Password change page detection
        if not ctx.change_password_url:
            if _is_page_type(body_lower, segments, CHANGE_PASSWORD_INDICATORS,
                             ["change-password", "update-password", "password"]):
                ctx.change_password_url = url

        # MFA page detection
        if not ctx.mfa_url:
            mfa_segments = ["mfa", "2fa", "otp", "totp", "two-factor", "verify-otp"]
            if any(seg in mfa_segments for seg in segments):
                ctx.mfa_url = url

    return ctx


def _is_page_type(
    body_lower: str,
    segments: list[str],
    content_indicators: list[str],
    url_keywords: list[str],
) -> bool:
    """Check if a page matches a type using both URL segments AND content.

    Requires BOTH:
    - URL path segment matches a keyword (e.g. /login, /forgot-password)
    - Page content has at least 2 matching indicators (e.g. type="password")
    """
    # URL segment must match
    segment_match = any(seg in url_keywords for seg in segments)
    if not segment_match:
        return False

    # Content must have at least 2 indicators
    matches = sum(1 for ind in content_indicators if ind in body_lower)
    return matches >= 2


class BaseAuthCheck(ABC):
    """Interface for all auth security checks."""

    check_id: str = ""
    name: str = ""
    requires_auth: bool = False  # True = needs credentials/session to run

    @abstractmethod
    async def run(
        self,
        target: str,
        transport: Transport,
        config: ArjunConfig,
        responses: dict[str, Response],
        endpoints: list[str],
        auth_ctx: AuthContext | None = None,
    ) -> list[Finding]:
        ...

    def _get_auth_headers(self, creds: AuthCredentials) -> dict[str, str]:
        """Build auth headers from credentials."""
        headers: dict[str, str] = {}
        if creds.access_token:
            headers["Authorization"] = f"{creds.token_type} {creds.access_token}"
        if creds.session_cookie:
            headers["Cookie"] = creds.session_cookie
        elif creds.cookie_name and creds.cookie_value:
            headers["Cookie"] = f"{creds.cookie_name}={creds.cookie_value}"
        return headers
