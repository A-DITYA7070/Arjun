"""Header check aggregator — runs all header checks against a response."""

from __future__ import annotations

from arjun.checks.base import BaseCheck
from arjun.checks.headers.csp import CSPCheck
from arjun.checks.headers.hsts import HSTSCheck
from arjun.checks.headers.x_frame import XFrameOptionsCheck
from arjun.checks.headers.cors import CORSCheck
from arjun.checks.headers.content_type import ContentTypeCheck
from arjun.checks.headers.referrer_policy import ReferrerPolicyCheck
from arjun.checks.headers.permissions_policy import PermissionsPolicyCheck
from arjun.checks.headers.cache_control import CacheControlCheck
from arjun.checks.headers.cookie_flags import CookieFlagsCheck
from arjun.checks.headers.server_info import ServerInfoCheck
from arjun.core.config import ArjunConfig
from arjun.core.engine import Finding
from arjun.core.transport import Response


# Map module names to check classes
CHECK_MAP: dict[str, type[BaseCheck]] = {
    "csp": CSPCheck,
    "hsts": HSTSCheck,
    "x_frame": XFrameOptionsCheck,
    "cors": CORSCheck,
    "content_type": ContentTypeCheck,
    "referrer_policy": ReferrerPolicyCheck,
    "permissions_policy": PermissionsPolicyCheck,
    "cache_control": CacheControlCheck,
    "cookie_flags": CookieFlagsCheck,
    "server_info": ServerInfoCheck,
}


class HeaderChecker:
    """Runs all enabled header security checks."""

    def __init__(self, config: ArjunConfig):
        self.config = config
        self.checks: list[BaseCheck] = []

        for module_name in config.checks.headers.modules:
            cls = CHECK_MAP.get(module_name)
            if cls:
                self.checks.append(cls())

    async def check(self, url: str, response: Response) -> list[Finding]:
        """Run all enabled header checks against a single response."""
        findings: list[Finding] = []
        for check in self.checks:
            results = await check.run(url, response)
            for f in results:
                f.category = "headers"
            findings.extend(results)
        return findings
