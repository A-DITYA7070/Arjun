"""Auth check aggregator -- runs all authentication checks against a target."""

from __future__ import annotations

from arjun.checks.auth.base import BaseAuthCheck, AuthContext, build_auth_context
from arjun.checks.auth.anti_automation import AntiAutomationCheck
from arjun.checks.auth.password_change_no_current import PasswordChangeNoCurrentCheck
from arjun.checks.auth.weak_password_policy import WeakPasswordPolicyCheck
from arjun.checks.auth.brute_force_lockout import BruteForceLockoutCheck
from arjun.checks.auth.email_credentials import EmailCredentialsCheck
from arjun.checks.auth.no_logout import NoLogoutCheck
from arjun.checks.auth.login_username_enum import LoginUsernameEnumCheck
from arjun.checks.auth.reset_username_enum import ResetUsernameEnumCheck
from arjun.checks.auth.insecure_password_reset import InsecurePasswordResetCheck
from arjun.checks.auth.missing_auth import MissingAuthCheck
from arjun.checks.auth.mfa_bypass import MFABypassCheck
from arjun.checks.auth.half_open_auth import HalfOpenAuthCheck
from arjun.checks.auth.lack_of_mfa import LackOfMFACheck
from arjun.core.config import ArjunConfig
from arjun.core.engine import Finding
from arjun.core.transport import Transport, Response


# Map module names (from config) to check classes
CHECK_MAP: dict[str, type[BaseAuthCheck]] = {
    "anti_automation": AntiAutomationCheck,
    "password_change_no_current": PasswordChangeNoCurrentCheck,
    "weak_password_policy": WeakPasswordPolicyCheck,
    "brute_force_lockout": BruteForceLockoutCheck,
    "email_credentials": EmailCredentialsCheck,
    "no_logout": NoLogoutCheck,
    "login_username_enum": LoginUsernameEnumCheck,
    "reset_username_enum": ResetUsernameEnumCheck,
    "insecure_password_reset": InsecurePasswordResetCheck,
    "missing_auth": MissingAuthCheck,
    "mfa_bypass": MFABypassCheck,
    "half_open_auth": HalfOpenAuthCheck,
    "lack_of_mfa": LackOfMFACheck,
}


class AuthChecker:
    """Runs all enabled authentication security checks.

    Flow:
    1. After recon discovers endpoints, build_auth_context() scans them
       to identify real auth pages (login, register, reset, etc.)
    2. If NO auth pages found → skip ALL auth checks (no false positives)
    3. If auth pages found → run applicable checks against verified pages
    4. Checks that need credentials (requires_auth=True) only run when
       the user provides --username/--token/--cookie via CLI or API
    """

    def __init__(self, config: ArjunConfig):
        self.config = config
        self.unauth_checks: list[BaseAuthCheck] = []
        self.auth_checks: list[BaseAuthCheck] = []

        for module_name in config.checks.auth.modules:
            cls = CHECK_MAP.get(module_name)
            if cls:
                instance = cls()
                if instance.requires_auth:
                    self.auth_checks.append(instance)
                else:
                    self.unauth_checks.append(instance)

    @property
    def total_checks(self) -> int:
        return len(self.unauth_checks) + len(self.auth_checks)

    async def check(
        self,
        target: str,
        transport: Transport,
        config: ArjunConfig,
        responses: dict[str, Response],
        endpoints: list[str],
        has_credentials: bool = False,
    ) -> tuple[list[Finding], AuthContext]:
        """Run auth checks against the target.

        Returns:
            Tuple of (findings, auth_context) so engine can log what was found.
        """
        # Step 1: Build auth context from discovered endpoints
        auth_ctx = await build_auth_context(
            endpoints=endpoints,
            responses=responses,
            transport=transport,
            creds=config.checks.credentials,
        )

        # Step 2: If no auth pages found at all, skip everything
        if not auth_ctx.has_any_auth_page:
            return [], auth_ctx

        findings: list[Finding] = []

        # Step 3: Run unauthenticated checks (always, if we have auth pages)
        checks_to_run = list(self.unauth_checks)

        # Step 4: Add authenticated checks only if credentials are available
        if has_credentials:
            checks_to_run.extend(self.auth_checks)

        for check in checks_to_run:
            try:
                results = await check.run(
                    target=target,
                    transport=transport,
                    config=config,
                    responses=responses,
                    endpoints=endpoints,
                    auth_ctx=auth_ctx,
                )
                for f in results:
                    f.category = "auth"
                findings.extend(results)
            except Exception:
                # Individual check failure should not stop others
                continue

        return findings, auth_ctx
