"""WordPress checker -- detects WordPress and runs WPScan + Nuclei with LLM analysis."""

from __future__ import annotations

import json
import re
from typing import Any

from rich.console import Console

from arjun.core.config import ArjunConfig
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Transport, Response
from arjun.tools.definitions.wpscan import WpscanTool
from arjun.tools.executor import ToolExecutor


# Nuclei tags and template IDs relevant to WordPress scanning
NUCLEI_WP_TAGS = [
    "wordpress",
    "wp-plugin",
    "wp-theme",
    "wp",
]

# Specific nuclei template IDs for WordPress
NUCLEI_WP_TEMPLATES = [
    # Core WordPress
    "wordpress-detect",
    "wordpress-version",
    "wordpress-login",
    "wordpress-xmlrpc-listmethods",
    "wordpress-xmlrpc-pingback",
    "wordpress-xmlrpc-brute-force",
    "wordpress-directory-listing",
    "wordpress-debug-log",
    "wordpress-emergency-script",
    "wordpress-installer",
    "wordpress-registration-enabled",
    "wordpress-user-enum",
    "wordpress-uploads-listing",
    "wordpress-readme-file",
    # Config & exposure
    "wp-config-backup",
    "wp-config",
    "wp-cron-check",
    "wp-ambiance",
    "wp-email-log",
    "wp-xmlrpc",
    # Common vulnerable plugins
    "wp-plugin-jetwoobuilder-lfi",
    "wp-plugin-jetelements-xss",
    "wp-plugin-flavor-rfi",
    "wp-plugin-flavorslidr-lfi",
    "wp-plugin-wordfence-xss",
    "wp-plugin-contact-form-7",
    "wp-plugin-duplicator",
    "wp-plugin-elementor",
    "wp-plugin-jetelements",
    "wp-plugin-jetwoobuilder",
    "wp-plugin-flavor",
    "wp-plugin-flavorslidr",
    "wp-plugin-learnpress-sqli",
    "wp-plugin-woocommerce-sqli",
    "wp-plugin-wpgateway-rce",
    # CVEs targeting WordPress
    "CVE-2017-5487",  # WP REST API user enum
    "CVE-2018-6389",  # WP DoS via load-scripts
    "CVE-2019-8942",  # WP crop image RCE
    "CVE-2019-8943",  # WP crop path traversal
    "CVE-2020-25213", # WP File Manager RCE
    "CVE-2020-35489", # Contact Form 7 unrestricted upload
    "CVE-2021-24145", # Modern Events Calendar
    "CVE-2021-25003", # WP Statistics SQLi
    "CVE-2021-34656", # WooCommerce auth bypass
    "CVE-2021-39327", # BulletProof Security lfi
    "CVE-2022-0739",  # BookingPress SQLi
    "CVE-2022-1903",  # ARMember auth bypass
    "CVE-2022-21661", # WP core SQLi
    "CVE-2022-4230",  # WP Statistics SQLi
    "CVE-2023-2732",  # MStore API auth bypass
    "CVE-2023-6553",  # Backup Migration RCE
    "CVE-2024-2876",  # Starter Templates SQLi
]

# Map WPScan finding check_ids to nuclei template IDs for cross-validation
WPSCAN_TO_NUCLEI_MAP: dict[str, dict[str, str]] = {
    "wpscan_wp_version": {"tags": "wordpress", "id": "wordpress-detect"},
    "wpscan_wp_version_insecure": {"tags": "wordpress", "id": "wordpress-version"},
    "wpscan_user_enum": {"tags": "wordpress", "id": "wordpress-user-enum"},
    "wpscan_config_backup": {"tags": "exposure", "id": "wp-config-backup"},
    "wpscan_interesting_xmlrpc": {"tags": "wordpress", "id": "wordpress-xmlrpc-listmethods"},
}


# Patterns that indicate WordPress
WP_INDICATORS = [
    "/wp-content/",
    "/wp-includes/",
    "/wp-admin/",
    "/wp-login.php",
    "/xmlrpc.php",
    "wp-json",
    "/wp-cron.php",
    'name="generator" content="WordPress',
    "wp-embed.min.js",
    "wp-emoji-release.min.js",
]


class WordPressChecker:
    """Detects WordPress sites and runs WPScan for vulnerability assessment."""

    def __init__(self, config: ArjunConfig, console: Console | None = None):
        self.config = config
        self.console = console or Console()

    def detect_wordpress(self, responses: dict[str, Response]) -> bool:
        """Check if the target is running WordPress based on response content."""
        for url, resp in responses.items():
            body = resp.body or ""
            headers_str = str(resp.headers)

            for indicator in WP_INDICATORS:
                if indicator.lower() in body.lower() or indicator.lower() in headers_str.lower():
                    return True

            # Check for X-Powered-By or Link header with wp-json
            if "wp-json" in headers_str.lower():
                return True
            x_powered = resp.headers.get("x-powered-by", "")
            if "wordpress" in x_powered.lower():
                return True

        return False

    async def check(
        self,
        target: str,
        transport: Transport,
        config: ArjunConfig,
        responses: dict[str, Response],
        endpoints: list[str],
        tool_executor: ToolExecutor | None = None,
        llm_brain: Any = None,
    ) -> list[Finding]:
        """Run WordPress-specific security checks.

        1. Detect if target is WordPress
        2. Run WPScan tool
        3. Run Nuclei with WordPress templates
        4. Cross-validate WPScan findings with Nuclei results
        5. Feed combined results to LLM for deeper analysis
        6. Return all findings
        """
        findings: list[Finding] = []

        # Step 1: Detect WordPress
        is_wp = self.detect_wordpress(responses)

        if not is_wp:
            # Try probing common WP paths
            is_wp = await self._probe_wordpress(target, transport)

        if not is_wp:
            self.console.print("    [dim]Target does not appear to be WordPress -- skipping[/dim]")
            return findings

        self.console.print("    [green]WordPress detected![/green]")

        # Step 2: Run WPScan
        self.console.print("    Running WPScan...")
        wpscan_findings, raw_wpscan_output = await self._run_wpscan(target, tool_executor)
        findings.extend(wpscan_findings)
        self.console.print(f"    WPScan findings: [cyan]{len(wpscan_findings)}[/cyan]")

        # Step 3: Run Nuclei with WordPress templates
        self.console.print("    Running Nuclei WordPress templates...")
        nuclei_findings, raw_nuclei_output = await self._run_nuclei_wp(target, tool_executor)
        self.console.print(f"    Nuclei WP findings: [cyan]{len(nuclei_findings)}[/cyan]")

        # Step 4: Cross-validate and merge
        findings = self._cross_validate(findings, nuclei_findings)

        # Add nuclei-only findings not already covered by WPScan
        existing_check_ids = {f.check_id for f in findings}
        for nf in nuclei_findings:
            if nf.check_id not in existing_check_ids:
                nf.category = "wordpress"
                findings.append(nf)
                self.console.print(f"    [cyan]+[/cyan] Nuclei-only: {nf.title}")

        # Step 5: LLM analysis of combined results
        combined_raw = ""
        if raw_wpscan_output:
            combined_raw += "=== WPSCAN OUTPUT ===\n" + raw_wpscan_output + "\n\n"
        if raw_nuclei_output:
            combined_raw += "=== NUCLEI OUTPUT ===\n" + raw_nuclei_output + "\n\n"

        if llm_brain and combined_raw:
            llm_findings = await self._llm_analyze(
                target, combined_raw, findings, responses, llm_brain
            )
            findings.extend(llm_findings)
            if llm_findings:
                self.console.print(
                    f"    LLM identified [cyan]{len(llm_findings)}[/cyan] additional findings"
                )

        # Tag all findings
        for f in findings:
            f.category = "wordpress"

        return findings

    async def _probe_wordpress(self, target: str, transport: Transport) -> bool:
        """Probe common WordPress paths to detect WP installations."""
        probe_paths = [
            "/wp-login.php",
            "/wp-admin/",
            "/wp-json/wp/v2/",
            "/xmlrpc.php",
            "/wp-content/",
        ]

        for path in probe_paths:
            url = target.rstrip("/") + path
            try:
                resp = await transport.get(url)
                if resp.status_code in (200, 301, 302, 403):
                    # wp-login returns 200, wp-admin redirects, wp-content might 403
                    if path == "/wp-login.php" and resp.status_code == 200:
                        return True
                    if path == "/wp-json/wp/v2/" and resp.status_code == 200 and resp.is_json:
                        return True
                    if path == "/xmlrpc.php" and resp.status_code == 200:
                        body = resp.body or ""
                        if "XML-RPC server accepts POST requests only" in body:
                            return True
            except Exception:
                continue

        return False

    async def _run_wpscan(
        self, target: str, tool_executor: ToolExecutor | None
    ) -> tuple[list[Finding], str]:
        """Execute WPScan and return findings + raw output."""
        if not tool_executor:
            return [], ""

        try:
            output = await tool_executor.run(
                tool_name="wpscan",
                args={"url": target},
            )

            if output.findings:
                return output.findings, output.stdout or json.dumps(output.raw_data or {})

            return [], output.stdout or ""

        except Exception as e:
            self.console.print(f"    [yellow]WPScan error: {e}[/yellow]")
            return [], ""

    async def _run_nuclei_wp(
        self, target: str, tool_executor: ToolExecutor | None
    ) -> tuple[list[Finding], str]:
        """Run Nuclei with WordPress-specific templates and tags."""
        if not tool_executor:
            return [], ""

        all_findings: list[Finding] = []
        all_raw: list[str] = []

        # Run 1: Tag-based scan (wordpress, wp-plugin, wp-theme)
        try:
            tag_output = await tool_executor.run("nuclei", {
                "target": target,
                "tags": ",".join(NUCLEI_WP_TAGS),
                "severity": "info,low,medium,high,critical",
            })
            if tag_output.success and tag_output.findings:
                for f in tag_output.findings:
                    f.category = "wordpress"
                all_findings.extend(tag_output.findings)
            if tag_output.stdout:
                all_raw.append(tag_output.stdout)
        except Exception as e:
            self.console.print(f"    [yellow]Nuclei WP tag scan error: {e}[/yellow]")

        # Run 2: Specific template IDs for known WordPress CVEs & checks
        # Batch into chunks to avoid overly long commands
        template_chunks = [
            NUCLEI_WP_TEMPLATES[i:i + 20]
            for i in range(0, len(NUCLEI_WP_TEMPLATES), 20)
        ]

        for chunk in template_chunks:
            try:
                # Use extra_flags to pass -id for specific templates
                id_flags = " ".join(f"-id {tid}" for tid in chunk)
                id_output = await tool_executor.run("nuclei", {
                    "target": target,
                    "severity": "info,low,medium,high,critical",
                    "extra_flags": id_flags,
                })
                if id_output.success and id_output.findings:
                    for f in id_output.findings:
                        f.category = "wordpress"
                    # Deduplicate by check_id
                    existing_ids = {f.check_id for f in all_findings}
                    for f in id_output.findings:
                        if f.check_id not in existing_ids:
                            all_findings.append(f)
                            existing_ids.add(f.check_id)
                if id_output.stdout:
                    all_raw.append(id_output.stdout)
            except Exception as e:
                self.console.print(f"    [yellow]Nuclei WP template scan error: {e}[/yellow]")

        raw_combined = "\n".join(all_raw)
        return all_findings, raw_combined

    def _cross_validate(
        self,
        wpscan_findings: list[Finding],
        nuclei_findings: list[Finding],
    ) -> list[Finding]:
        """Cross-validate WPScan findings with Nuclei results.

        If nuclei confirms a WPScan finding, mark it as nuclei_validated
        and boost its confidence score.
        """
        nuclei_template_ids = {
            f.nuclei_template_id for f in nuclei_findings if f.nuclei_template_id
        }
        nuclei_titles_lower = {
            f.title.lower() for f in nuclei_findings
        }

        for finding in wpscan_findings:
            if finding.nuclei_validated:
                continue

            # Check 1: Direct mapping from WPScan check_id to nuclei template
            mapping = WPSCAN_TO_NUCLEI_MAP.get(finding.check_id)
            if mapping and mapping.get("id") in nuclei_template_ids:
                finding.nuclei_validated = True
                finding.nuclei_template_id = mapping["id"]
                finding.confidence = min(finding.confidence + 20, 100)
                self.console.print(
                    f"    [green]+[/green] {finding.title} -- confirmed by nuclei"
                )
                continue

            # Check 2: Fuzzy match on title keywords
            title_lower = finding.title.lower()
            for ntitle in nuclei_titles_lower:
                # Match if a significant keyword from wpscan appears in nuclei title
                keywords = [w for w in title_lower.split() if len(w) > 4]
                matches = sum(1 for kw in keywords if kw in ntitle)
                if matches >= 2:
                    finding.nuclei_validated = True
                    finding.confidence = min(finding.confidence + 15, 100)
                    self.console.print(
                        f"    [green]+[/green] {finding.title} -- likely confirmed by nuclei"
                    )
                    break

            # Check 3: CVE match
            cve_pattern = re.compile(r'CVE-\d{4}-\d+', re.IGNORECASE)
            finding_cves = set(cve_pattern.findall(finding.title + " " + finding.description))
            if finding_cves:
                for nf in nuclei_findings:
                    nuclei_cves = set(cve_pattern.findall(
                        nf.title + " " + nf.description + " " + nf.check_id
                    ))
                    if finding_cves & nuclei_cves:
                        finding.nuclei_validated = True
                        finding.nuclei_template_id = nf.nuclei_template_id or nf.check_id
                        finding.confidence = min(finding.confidence + 25, 100)
                        self.console.print(
                            f"    [green]+[/green] {finding.title} -- CVE confirmed by nuclei"
                        )
                        break

        return wpscan_findings

    async def _llm_analyze(
        self,
        target: str,
        raw_output: str,
        existing_findings: list[Finding],
        responses: dict[str, Response],
        llm_brain: Any,
    ) -> list[Finding]:
        """Use LLM to analyze WPScan raw output for deeper insights."""
        additional_findings: list[Finding] = []

        try:
            # Truncate raw output if too large
            output_for_llm = raw_output[:8000] if len(raw_output) > 8000 else raw_output

            existing_titles = [f.title for f in existing_findings]

            prompt_messages = [
                {
                    "role": "system",
                    "content": (
                        "You are a WordPress security expert analyzing WPScan and Nuclei scan output. "
                        "Your job is to identify vulnerabilities, misconfigurations, and security "
                        "risks that the automated parsers may have missed.\n\n"
                        "Focus on:\n"
                        "- Plugin/theme vulnerabilities and their real-world exploitability\n"
                        "- Correlating WPScan and Nuclei findings for higher confidence\n"
                        "- WordPress configuration weaknesses (debug mode, file editing, etc.)\n"
                        "- Exposed sensitive files or endpoints\n"
                        "- User enumeration and brute-force attack surface\n"
                        "- XML-RPC abuse potential (pingback DDoS, credential brute-force)\n"
                        "- REST API exposure risks (user enum via /wp-json/wp/v2/users)\n"
                        "- Version-specific known exploits and CVE chains\n"
                        "- Supply chain risks from abandoned/vulnerable plugins\n\n"
                        "Return ONLY a JSON object with this structure:\n"
                        '{"findings": [{"title": "...", "severity": "critical|high|medium|low|info", '
                        '"confidence": 0-100, "description": "...", "evidence": "...", '
                        '"remediation": "...", "check_id": "wp_llm_..."}]}\n\n'
                        "Do NOT repeat findings that are already identified. "
                        "Only add NEW insights the parsers missed."
                    ),
                },
                {
                    "role": "user",
                    "content": (
                        f"Target: {target}\n\n"
                        f"Scanner Output (WPScan + Nuclei):\n{output_for_llm}\n\n"
                        f"Already identified findings ({len(existing_findings)}):\n"
                        f"{json.dumps(existing_titles, indent=2)}\n\n"
                        "Analyze the combined WPScan and Nuclei output. Identify any additional "
                        "vulnerabilities, attack chains, or security concerns the parsers missed. "
                        "Return JSON only."
                    ),
                },
            ]

            resp = await llm_brain.llm.complete(prompt_messages)
            data = resp.parse_json()
            llm_findings = data.get("findings", [])

            severity_map = {
                "critical": Severity.CRITICAL,
                "high": Severity.HIGH,
                "medium": Severity.MEDIUM,
                "low": Severity.LOW,
                "info": Severity.INFO,
            }

            for lf in llm_findings:
                sev = severity_map.get(lf.get("severity", "info").lower(), Severity.INFO)
                additional_findings.append(Finding(
                    title=lf.get("title", "LLM-identified WordPress issue"),
                    severity=sev,
                    confidence=lf.get("confidence", 60),
                    url=target,
                    check_id=lf.get("check_id", "wpscan_llm_finding"),
                    category="wordpress",
                    description=lf.get("description", ""),
                    evidence=lf.get("evidence", ""),
                    remediation=lf.get("remediation", ""),
                ))

        except Exception as e:
            self.console.print(f"    [yellow]LLM WordPress analysis skipped: {e}[/yellow]")

        return additional_findings
