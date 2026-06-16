"""Core scan engine — orchestrates the full scan pipeline."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from rich.console import Console
from rich.table import Table

from arjun.core.config import ArjunConfig
from arjun.core.transport import Transport, Response


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_COLORS = {
    Severity.CRITICAL: "bright_red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "blue",
    Severity.INFO: "dim",
}


@dataclass
class Finding:
    """A single security finding."""
    title: str
    severity: Severity
    confidence: int  # 0-100
    url: str
    check_id: str
    category: str = "general"  # headers, auth, jwt, general, etc.
    description: str = ""
    evidence: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    raw_headers: dict[str, str] = field(default_factory=dict)
    nuclei_validated: bool = False
    nuclei_template_id: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


MAX_INSTANCES_PER_FINDING = 5


@dataclass
class ScanResult:
    """Aggregated scan results."""
    target: str
    start_time: float = 0.0
    end_time: float = 0.0
    endpoints_discovered: list[str] = field(default_factory=list)
    responses: dict[str, Response] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    manual_tests: list[dict[str, str]] = field(default_factory=list)
    tool_outputs: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    suppressed_counts: dict[str, int] = field(default_factory=dict)

    @property
    def duration_seconds(self) -> float:
        return self.end_time - self.start_time

    def add_finding(self, finding: Finding) -> None:
        """Add a finding, capping at MAX_INSTANCES_PER_FINDING per check_id."""
        current_count = sum(
            1 for f in self.findings if f.check_id == finding.check_id
        )
        if current_count < MAX_INSTANCES_PER_FINDING:
            self.findings.append(finding)
        else:
            # Track how many were suppressed
            self.suppressed_counts[finding.check_id] = (
                self.suppressed_counts.get(finding.check_id, 0) + 1
            )

    def findings_by_severity(self) -> dict[Severity, list[Finding]]:
        result: dict[Severity, list[Finding]] = {s: [] for s in Severity}
        for f in self.findings:
            result[f.severity].append(f)
        return result

    def findings_by_category(self) -> dict[str, list[Finding]]:
        result: dict[str, list[Finding]] = {}
        for f in self.findings:
            cat = f.category or "general"
            if cat not in result:
                result[cat] = []
            result[cat].append(f)
        return result


class ScanEngine:
    """Main scan orchestrator."""

    def __init__(self, config: ArjunConfig, console: Console | None = None):
        self.config = config
        self.console = console or Console()
        self.transport = Transport(config)
        self.result = ScanResult(target=config.target.url)

        # These are set during setup
        self._header_checker: Any = None
        self._auth_checker: Any = None
        self._wp_checker: Any = None
        self._llm_brain: Any = None
        self._tool_executor: Any = None
        self._nuclei_validator: Any = None
        self._recon: Any = None

    def set_header_checker(self, checker: Any) -> None:
        self._header_checker = checker

    def set_auth_checker(self, checker: Any) -> None:
        self._auth_checker = checker

    def set_wp_checker(self, checker: Any) -> None:
        self._wp_checker = checker

    def set_llm_brain(self, brain: Any) -> None:
        self._llm_brain = brain

    def set_tool_executor(self, executor: Any) -> None:
        self._tool_executor = executor

    def set_nuclei_validator(self, validator: Any) -> None:
        self._nuclei_validator = validator

    def set_recon(self, recon: Any) -> None:
        self._recon = recon

    async def run(self) -> ScanResult:
        """Execute the full scan pipeline."""
        self.result.start_time = time.time()
        target = self.config.target.url

        self.console.rule(f"[bold red]Zero - Dimension[/bold red] [bold cyan]-- Target: {target}")

        try:
            # Phase 1: Initial request + recon
            await self._phase_recon(target)

            # Phase 2: LLM advises on test plan
            await self._phase_llm_advise()

            # Phase 3: Run header checks
            await self._phase_header_checks()

            # Phase 3.5: Run auth checks
            await self._phase_auth_checks()

            # Phase 3.6: WordPress scan
            await self._phase_wordpress_scan()

            # Phase 4: Run external tools (LLM-directed)
            await self._phase_tool_execution()

            # Phase 5: Nuclei mandatory validation
            await self._phase_nuclei_validation()

            # Phase 6: LLM confidence scoring
            await self._phase_confidence_scoring()

            # Phase 7: Manual test advisory
            await self._phase_manual_advisory()

        except Exception as e:
            self.result.errors.append(f"Scan error: {e}")
            self.console.print(f"[red]Scan error: {e}[/red]")

        finally:
            self.result.end_time = time.time()
            await self.transport.close()

        self._print_summary()
        return self.result

    async def _phase_recon(self, target: str) -> None:
        """Phase 1: Initial request and endpoint discovery."""
        self.console.print("\n[bold green][Phase 1][/bold green] Recon & Discovery")

        # Hit the target
        try:
            resp = await self.transport.get(target)
            self.result.responses[target] = resp
            self.result.endpoints_discovered.append(target)
            self.console.print(
                f"  Target responded: [cyan]{resp.status_code}[/cyan] "
                f"({resp.elapsed_ms:.0f}ms)"
            )
        except Exception as e:
            self.result.errors.append(f"Target unreachable: {e}")
            self.console.print(f"  [red]Target unreachable: {e}[/red]")
            return

        # Run recon if available
        if self._recon:
            discovered = await self._recon.discover(target, self.transport)
            for url in discovered:
                if url not in self.result.endpoints_discovered:
                    self.result.endpoints_discovered.append(url)
                    try:
                        resp = await self.transport.get(url)
                        self.result.responses[url] = resp
                    except Exception:
                        pass
            self.console.print(
                f"  Endpoints discovered: [cyan]{len(self.result.endpoints_discovered)}[/cyan]"
            )

    async def _phase_llm_advise(self) -> None:
        """Phase 2: LLM recommends test plan."""
        if not self._llm_brain or not self.config.llm.tasks.recon_advisor:
            return

        self.console.print("\n[bold green][Phase 2][/bold green] LLM Test Planning")
        try:
            advice = await self._llm_brain.advise_recon(
                endpoints=self.result.endpoints_discovered,
                responses=self.result.responses,
            )
            if advice:
                self.console.print(f"  LLM suggestions received: {len(advice)} items")
        except Exception as e:
            self.console.print(f"  [yellow]LLM advisor skipped: {e}[/yellow]")

    async def _phase_header_checks(self) -> None:
        """Phase 3: Run automated header security checks."""
        if not self._header_checker or not self.config.checks.headers.enabled:
            return

        self.console.print("\n[bold green][Phase 3][/bold green] Header Security Checks")
        for url, resp in self.result.responses.items():
            findings = await self._header_checker.check(url, resp)
            for f in findings:
                self.result.add_finding(f)

        count = len(self.result.findings)
        suppressed = sum(self.result.suppressed_counts.values())
        self.console.print(f"  Header findings: [cyan]{count}[/cyan]")
        if suppressed:
            self.console.print(
                f"  [dim]({suppressed} additional instances suppressed — "
                f"max {MAX_INSTANCES_PER_FINDING} per finding type)[/dim]"
            )

    async def _phase_auth_checks(self) -> None:
        """Phase 3.5: Run authentication security checks.

        1. Scans recon-discovered endpoints to identify real auth pages
        2. If no auth pages found → skips entirely (no false positives)
        3. Runs unauthenticated checks against verified auth pages
        4. Runs authenticated checks only when user provides credentials
        """
        if not self._auth_checker or not self.config.checks.auth.enabled:
            return

        self.console.print(
            "\n[bold green][Phase 3.5][/bold green] Authentication Security Checks"
        )

        creds = self.config.checks.credentials
        has_creds = any([
            creds.username, creds.session_cookie,
            creds.access_token, creds.cookie_value,
        ])

        pre_count = len(self.result.findings)

        findings, auth_ctx = await self._auth_checker.check(
            target=self.config.target.url,
            transport=self.transport,
            config=self.config,
            responses=self.result.responses,
            endpoints=self.result.endpoints_discovered,
            has_credentials=has_creds,
        )

        if not auth_ctx.has_any_auth_page:
            self.console.print(
                "  [dim]No auth pages (login, register, reset) found in "
                f"{len(self.result.endpoints_discovered)} discovered endpoints — "
                "skipping auth checks[/dim]"
            )
            return

        # Log what auth pages were identified
        self.console.print(f"  Auth pages found: [cyan]{auth_ctx.summary()}[/cyan]")

        if not has_creds and self._auth_checker.auth_checks:
            skipped = len(self._auth_checker.auth_checks)
            self.console.print(
                f"  [dim]({skipped} authenticated checks skipped — "
                f"no credentials provided)[/dim]"
            )

        for f in findings:
            self.result.add_finding(f)

        new_findings = len(self.result.findings) - pre_count
        self.console.print(f"  Auth findings: [cyan]{new_findings}[/cyan]")

    async def _phase_wordpress_scan(self) -> None:
        """Phase 3.6: WordPress vulnerability scan."""
        if not self._wp_checker:
            return

        self.console.print(
            "\n[bold green][Phase 3.6][/bold green] WordPress Security Scan"
        )
        pre_count = len(self.result.findings)

        findings = await self._wp_checker.check(
            target=self.config.target.url,
            transport=self.transport,
            config=self.config,
            responses=self.result.responses,
            endpoints=self.result.endpoints_discovered,
            tool_executor=self._tool_executor,
            llm_brain=self._llm_brain,
        )
        for f in findings:
            self.result.add_finding(f)

        wp_count = len(self.result.findings) - pre_count
        self.console.print(f"  WordPress findings: [cyan]{wp_count}[/cyan]")

    async def _phase_tool_execution(self) -> None:
        """Phase 4: Run external tools."""
        if not self._tool_executor:
            return

        self.console.print("\n[bold green][Phase 4][/bold green] External Tool Execution")

        # Ask LLM what tools to run
        tool_calls = []
        if self._llm_brain and self.config.llm.tasks.request_planner:
            try:
                tool_calls = await self._llm_brain.plan_tool_calls(
                    endpoints=self.result.endpoints_discovered,
                    responses=self.result.responses,
                    findings_so_far=self.result.findings,
                )
            except Exception as e:
                self.console.print(f"  [yellow]LLM tool planning skipped: {e}[/yellow]")

        # Execute planned tool calls
        for tc in tool_calls:
            try:
                self.console.print(f"  Running: [cyan]{tc.get('tool')}[/cyan] — {tc.get('reason', '')}")
                output = await self._tool_executor.run(
                    tool_name=tc["tool"],
                    args=tc.get("args", {}),
                )
                self.result.tool_outputs[tc["tool"]] = output

                # Parse tool findings
                if output.findings:
                    for f in output.findings:
                        self.result.add_finding(f)

            except Exception as e:
                self.console.print(f"  [red]Tool {tc.get('tool')} failed: {e}[/red]")
                self.result.errors.append(f"Tool {tc.get('tool')} failed: {e}")

    async def _phase_nuclei_validation(self) -> None:
        """Phase 5: Mandatory nuclei cross-validation of all findings."""
        if not self._nuclei_validator:
            return

        if not self.config.tools.nuclei.mandatory:
            return

        self.console.print("\n[bold green][Phase 5][/bold green] Nuclei Cross-Validation")
        try:
            validated = await self._nuclei_validator.validate_findings(
                target=self.config.target.url,
                findings=self.result.findings,
            )
            self.result.findings = validated
            confirmed = sum(1 for f in validated if f.nuclei_validated)
            self.console.print(
                f"  Nuclei confirmed: [green]{confirmed}[/green]/"
                f"{len(validated)} findings"
            )
        except Exception as e:
            self.console.print(f"  [yellow]Nuclei validation skipped: {e}[/yellow]")

    async def _phase_confidence_scoring(self) -> None:
        """Phase 6: LLM-powered confidence scoring."""
        if not self._llm_brain or not self.config.llm.tasks.confidence_scorer:
            return

        self.console.print("\n[bold green][Phase 6][/bold green] LLM Confidence Scoring")
        try:
            scored = await self._llm_brain.score_findings(self.result.findings)
            self.result.findings = scored
            self.console.print(f"  Scored {len(scored)} findings")
        except Exception as e:
            self.console.print(f"  [yellow]LLM scoring skipped: {e}[/yellow]")

    async def _phase_manual_advisory(self) -> None:
        """Phase 7: LLM advises on manual tests."""
        if not self._llm_brain or not self.config.llm.tasks.manual_advisor:
            return

        self.console.print("\n[bold green][Phase 7][/bold green] Manual Test Advisory")
        try:
            manual = await self._llm_brain.advise_manual_tests(
                endpoints=self.result.endpoints_discovered,
                findings=self.result.findings,
            )
            self.result.manual_tests = manual
            self.console.print(f"  Manual tests suggested: [cyan]{len(manual)}[/cyan]")
        except Exception as e:
            self.console.print(f"  [yellow]Manual advisory skipped: {e}[/yellow]")

    def _print_summary(self) -> None:
        """Print findings summary table."""
        self.console.print()
        self.console.rule("[bold cyan]Scan Summary")
        total_suppressed = sum(self.result.suppressed_counts.values())
        self.console.print(
            f"  Target: {self.result.target}\n"
            f"  Duration: {self.result.duration_seconds:.1f}s\n"
            f"  Endpoints: {len(self.result.endpoints_discovered)}\n"
            f"  Total Findings: {len(self.result.findings)}"
            f" [dim](+{total_suppressed} suppressed)[/dim]\n"
            f"  Errors: {len(self.result.errors)}"
        )

        if self.result.suppressed_counts:
            self.console.print(
                f"\n  [dim]Instance cap: {MAX_INSTANCES_PER_FINDING} per finding type. "
                f"Suppressed:[/dim]"
            )
            for check_id, cnt in sorted(
                self.result.suppressed_counts.items(), key=lambda x: -x[1]
            ):
                self.console.print(f"    [dim]{check_id}: +{cnt} more instances[/dim]")

        if not self.result.findings:
            self.console.print("\n  [green]No findings detected.[/green]")
            return

        # Print findings grouped by category
        by_cat = self.result.findings_by_category()
        CATEGORY_LABELS = {
            "headers": "Header Security",
            "auth": "Authentication",
            "wordpress": "WordPress",
            "jwt": "JWT Security",
            "general": "General",
        }

        for cat, cat_findings in sorted(by_cat.items()):
            label = CATEGORY_LABELS.get(cat, cat.title())
            table = Table(title=f"{label} Findings", show_lines=True)
            table.add_column("#", style="dim", width=4)
            table.add_column("Severity", width=10)
            table.add_column("Confidence", width=10)
            table.add_column("Title", min_width=30)
            table.add_column("URL", min_width=20)
            table.add_column("Nuclei", width=7)

            for i, f in enumerate(
                sorted(cat_findings, key=lambda x: list(Severity).index(x.severity)),
                1,
            ):
                sev_color = SEVERITY_COLORS.get(f.severity, "white")
                nuclei_mark = "[green]Y[/green]" if f.nuclei_validated else "[dim]-[/dim]"
                table.add_row(
                    str(i),
                    f"[{sev_color}]{f.severity.value.upper()}[/{sev_color}]",
                    f"{f.confidence}/100",
                    f.title,
                    f.url,
                    nuclei_mark,
                )

            self.console.print(table)

        # Manual tests
        if self.result.manual_tests:
            self.console.print("\n[bold yellow]Manual Tests Required:[/bold yellow]")
            for mt in self.result.manual_tests:
                self.console.print(f"  - {mt.get('title', 'N/A')}")
                if mt.get("steps"):
                    self.console.print(f"    Steps: {mt['steps']}")
