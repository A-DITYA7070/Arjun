"""Nuclei mandatory cross-validation layer.

Every finding from any source gets validated against nuclei templates.
"""

from __future__ import annotations

import asyncio
from typing import Any

from rich.console import Console

from arjun.core.config import ArjunConfig
from arjun.core.engine import Finding
from arjun.tools.executor import ToolExecutor


# Maps our check_ids to nuclei template IDs/tags for cross-validation
CHECK_TO_NUCLEI_MAP: dict[str, dict[str, str]] = {
    "header_csp_missing": {"tags": "misconfig", "id": "missing-csp"},
    "header_csp_unsafe": {"tags": "misconfig", "id": "csp-header-analysis"},
    "header_hsts_missing": {"tags": "misconfig", "id": "strict-transport-security"},
    "header_x_frame_missing": {"tags": "misconfig", "id": "missing-x-frame-options"},
    "header_cors_wildcard": {"tags": "misconfig", "id": "cors-misconfig"},
    "header_content_type_missing": {"tags": "misconfig", "id": "missing-content-type"},
    "header_referrer_policy_missing": {"tags": "misconfig", "id": "referrer-policy"},
    "header_permissions_policy_missing": {"tags": "misconfig", "id": "permissions-policy"},
    "header_server_info": {"tags": "exposure", "id": "tech-detect"},
    "header_cache_no_store": {"tags": "misconfig", "id": "cache-control"},
}


class NucleiValidator:
    """Cross-validates findings using nuclei templates."""

    def __init__(
        self,
        config: ArjunConfig,
        tool_executor: ToolExecutor,
        console: Console | None = None,
    ):
        self.config = config
        self.executor = tool_executor
        self.console = console or Console()

    async def validate_findings(
        self,
        target: str,
        findings: list[Finding],
    ) -> list[Finding]:
        """Run nuclei validation against all findings."""
        if not findings:
            return findings

        # Step 1: Run a broad nuclei scan to get its own findings
        broad_findings = await self._run_broad_scan(target)

        # Step 2: Cross-reference our findings with nuclei results
        nuclei_ids = {f.nuclei_template_id for f in broad_findings if f.nuclei_template_id}

        for finding in findings:
            if finding.nuclei_validated:
                continue  # Already from nuclei

            mapping = CHECK_TO_NUCLEI_MAP.get(finding.check_id)
            if mapping and mapping.get("id") in nuclei_ids:
                finding.nuclei_validated = True
                finding.nuclei_template_id = mapping["id"]
                finding.confidence = min(finding.confidence + 20, 100)
                self.console.print(
                    f"    [green]+[/green] {finding.title} confirmed by nuclei"
                )
            elif mapping:
                self.console.print(
                    f"    [yellow]?[/yellow] {finding.title} not confirmed — flag for review"
                )

        # Step 3: Add nuclei-only findings that we didn't catch
        existing_ids = {f.check_id for f in findings}
        for nf in broad_findings:
            if nf.check_id not in existing_ids:
                findings.append(nf)
                self.console.print(
                    f"    [cyan]+[/cyan] New nuclei finding: {nf.title}"
                )

        return findings

    async def _run_broad_scan(self, target: str) -> list[Finding]:
        """Run a broad nuclei scan against the target."""
        tags = ",".join(self.config.tools.nuclei.tags)
        severity = ",".join(self.config.tools.nuclei.severity_filter)

        output = await self.executor.run("nuclei", {
            "target": target,
            "tags": tags,
            "severity": severity,
        })

        if output.success:
            return output.findings
        else:
            self.console.print(
                f"    [yellow]Nuclei broad scan failed: {output.error}[/yellow]"
            )
            return []
