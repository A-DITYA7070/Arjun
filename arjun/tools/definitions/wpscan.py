"""WPScan tool definition -- WordPress vulnerability scanner."""

from __future__ import annotations

import json
from typing import Any

from arjun.core.config import ArjunConfig, ProxyConfig
from arjun.core.engine import Finding, Severity
from arjun.tools.definitions.base import BaseToolDef, ToolOutput


WPSCAN_SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


class WpscanTool(BaseToolDef):
    name = "wpscan"
    binary = "wpscan"
    required = False
    output_format = "json"

    def __init__(self, config: ArjunConfig):
        self.config = config
        self.binary = config.tools.paths.get("wpscan", "wpscan")

    def build_command(
        self,
        args: dict[str, Any],
        proxy: ProxyConfig | None = None,
    ) -> list[str]:
        target = args["url"]

        cmd = [
            self.binary,
            "--url", target,
            "--format", "json",
            "--no-banner",
            "--random-user-agent",
        ]

        # API token for vulnerability data
        api_token = args.get("api_token") or self.config.tools.wpscan.api_token
        if api_token:
            cmd.extend(["--api-token", api_token])

        # Enumerate options
        enumerate_opts = args.get("enumerate", self.config.tools.wpscan.enumerate)
        if enumerate_opts:
            cmd.extend(["--enumerate", enumerate_opts])

        # Detection mode
        detection = args.get("detection_mode", self.config.tools.wpscan.detection_mode)
        if detection:
            cmd.extend(["--detection-mode", detection])

        # Plugins detection
        plugins_detection = args.get("plugins_detection", self.config.tools.wpscan.plugins_detection)
        if plugins_detection:
            cmd.extend(["--plugins-detection", plugins_detection])

        # Force (don't check if target is WordPress)
        if args.get("force", False):
            cmd.append("--force")

        # Stealthy mode
        if args.get("stealthy", False):
            cmd.append("--stealthy")

        # Max threads
        threads = args.get("threads", self.config.tools.wpscan.threads)
        if threads:
            cmd.extend(["--max-threads", str(threads)])

        # Password attack wordlist
        wordlist = args.get("wordlist")
        if wordlist:
            cmd.extend(["--passwords", wordlist])
            usernames = args.get("usernames")
            if usernames:
                cmd.extend(["--usernames", usernames])

        # Proxy
        if proxy and proxy.enabled:
            cmd.extend(["--proxy", proxy.url])

        # Disable SSL verification (common for pentesting)
        cmd.append("--disable-tls-checks")

        # Extra flags
        if args.get("extra_flags"):
            cmd.extend(args["extra_flags"].split())

        return cmd

    def parse_output(self, stdout: str, stderr: str) -> ToolOutput:
        output = ToolOutput(tool_name=self.name, success=True)

        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            output.success = False
            output.error = "Failed to parse WPScan JSON output"
            output.stderr = stderr
            return output

        output.raw_data = data

        # Parse WordPress version info
        wp_version = data.get("version", {})
        if wp_version:
            ver = wp_version.get("number", "unknown")
            status = wp_version.get("status", "")
            interesting = wp_version.get("interesting_entries", [])

            if status == "insecure":
                output.findings.append(Finding(
                    title=f"Outdated WordPress Version: {ver}",
                    severity=Severity.HIGH,
                    confidence=90,
                    url=data.get("target_url", ""),
                    check_id="wpscan_wp_version_insecure",
                    category="wordpress",
                    description=f"WordPress version {ver} is marked as insecure and has known vulnerabilities.",
                    evidence=f"Detected version: {ver}, Status: {status}",
                    remediation="Update WordPress to the latest stable version.",
                ))

                # Version-specific vulnerabilities
                for vuln in wp_version.get("vulnerabilities", []):
                    output.findings.append(self._parse_vulnerability(
                        vuln, data.get("target_url", ""), "wpscan_wp_core"
                    ))
            elif ver != "unknown":
                output.findings.append(Finding(
                    title=f"WordPress Version Detected: {ver}",
                    severity=Severity.INFO,
                    confidence=85,
                    url=data.get("target_url", ""),
                    check_id="wpscan_wp_version",
                    category="wordpress",
                    description=f"WordPress version {ver} detected.",
                    evidence=f"Version: {ver}" + (f"\nEntries: {'; '.join(interesting)}" if interesting else ""),
                ))

        # Parse main theme
        main_theme = data.get("main_theme", {})
        if main_theme:
            self._parse_extension(main_theme, "theme", data.get("target_url", ""), output)

        # Parse plugins
        plugins = data.get("plugins", {})
        for plugin_name, plugin_data in plugins.items():
            self._parse_extension(plugin_data, "plugin", data.get("target_url", ""), output)

        # Parse themes (additional)
        themes = data.get("themes", {})
        for theme_name, theme_data in themes.items():
            if theme_name != main_theme.get("slug", ""):
                self._parse_extension(theme_data, "theme", data.get("target_url", ""), output)

        # Parse users
        users = data.get("users", {})
        if users:
            usernames = list(users.keys())
            output.findings.append(Finding(
                title=f"WordPress Users Enumerated ({len(usernames)} found)",
                severity=Severity.MEDIUM,
                confidence=85,
                url=data.get("target_url", ""),
                check_id="wpscan_user_enum",
                category="wordpress",
                description=f"User enumeration successful. Found {len(usernames)} user(s).",
                evidence=f"Users: {', '.join(usernames[:10])}" + (f" (+{len(usernames)-10} more)" if len(usernames) > 10 else ""),
                remediation="Disable user enumeration via REST API and author archives. "
                            "Use plugins like 'Stop User Enumeration' or add rewrite rules.",
            ))

        # Parse password attack results
        password_attack = data.get("password_attack", {})
        if password_attack:
            for username, pwd_data in password_attack.items():
                if pwd_data.get("password"):
                    output.findings.append(Finding(
                        title=f"Weak Credentials Found: {username}",
                        severity=Severity.CRITICAL,
                        confidence=100,
                        url=data.get("target_url", "") + "/wp-login.php",
                        check_id="wpscan_weak_password",
                        category="wordpress",
                        description=f"Successfully brute-forced password for user '{username}'.",
                        evidence=f"Username: {username}, Password: {pwd_data['password']}",
                        remediation="Enforce strong password policies. Implement 2FA. "
                                    "Use login rate limiting and account lockout.",
                    ))

        # Parse interesting findings
        interesting = data.get("interesting_findings", [])
        for item in interesting:
            url = item.get("url", "")
            itype = item.get("type", "")
            entries = item.get("interesting_entries", [])
            to_s = item.get("to_s", "")

            # Determine severity based on type
            sev = Severity.INFO
            if "backup" in itype.lower() or "backup" in to_s.lower():
                sev = Severity.HIGH
            elif "debug" in itype.lower() or "debug" in to_s.lower():
                sev = Severity.MEDIUM
            elif "upload" in to_s.lower() or "listing" in to_s.lower():
                sev = Severity.LOW

            title = to_s.split("\n")[0] if to_s else f"Interesting finding: {itype}"
            output.findings.append(Finding(
                title=f"[WPScan] {title}",
                severity=sev,
                confidence=70,
                url=url,
                check_id=f"wpscan_interesting_{itype}",
                category="wordpress",
                description=to_s,
                evidence="\n".join(entries) if entries else "",
            ))

        # Parse config backups
        config_backups = data.get("config_backups", {})
        for backup_url, backup_data in config_backups.items():
            output.findings.append(Finding(
                title=f"[WPScan] WordPress Config Backup Exposed",
                severity=Severity.CRITICAL,
                confidence=95,
                url=backup_url,
                check_id="wpscan_config_backup",
                category="wordpress",
                description="WordPress configuration backup file is publicly accessible. "
                            "This may contain database credentials and secret keys.",
                evidence=f"Backup URL: {backup_url}",
                remediation="Remove backup files from the web root. "
                            "Restrict access to sensitive files via .htaccess or server config.",
            ))

        # Parse DB exports
        db_exports = data.get("db_exports", {})
        for export_url, export_data in db_exports.items():
            output.findings.append(Finding(
                title=f"[WPScan] Database Export Exposed",
                severity=Severity.CRITICAL,
                confidence=95,
                url=export_url,
                check_id="wpscan_db_export",
                category="wordpress",
                description="Database export file is publicly accessible.",
                evidence=f"Export URL: {export_url}",
                remediation="Remove database exports from the web root immediately.",
            ))

        # Parse timthumbs
        timthumbs = data.get("timthumbs", {})
        for tt_url, tt_data in timthumbs.items():
            output.findings.append(Finding(
                title=f"[WPScan] TimThumb File Found",
                severity=Severity.HIGH,
                confidence=80,
                url=tt_url,
                check_id="wpscan_timthumb",
                category="wordpress",
                description="TimThumb script detected. Known to have remote code execution vulnerabilities.",
                evidence=f"TimThumb URL: {tt_url}",
                remediation="Remove or update TimThumb. Consider using WordPress built-in image handling.",
            ))

        # Not WordPress
        if data.get("not_fully_configured") or (not wp_version and not plugins and not users):
            if not output.findings:
                output.findings.append(Finding(
                    title="WPScan: Target may not be WordPress",
                    severity=Severity.INFO,
                    confidence=50,
                    url=data.get("target_url", ""),
                    check_id="wpscan_not_wordpress",
                    category="wordpress",
                    description="WPScan could not confirm the target is running WordPress.",
                    evidence=stderr[:500] if stderr else "No WordPress indicators found.",
                ))

        return output

    def _parse_vulnerability(self, vuln: dict, target_url: str, check_prefix: str) -> Finding:
        """Parse a single WPScan vulnerability entry into a Finding."""
        title = vuln.get("title", "Unknown vulnerability")
        vuln_type = vuln.get("vuln_type", "")
        fixed_in = vuln.get("fixed_in", "")
        references = []
        refs = vuln.get("references", {})
        for ref_type, ref_list in refs.items():
            if isinstance(ref_list, list):
                references.extend(ref_list)
            elif isinstance(ref_list, str):
                references.append(ref_list)

        # Map CVE-based severity or use provided
        severity = Severity.HIGH
        if any(kw in title.lower() for kw in ["rce", "remote code", "sql injection", "arbitrary file"]):
            severity = Severity.CRITICAL
        elif any(kw in title.lower() for kw in ["xss", "cross-site", "csrf"]):
            severity = Severity.MEDIUM

        remediation = "Update to the latest version."
        if fixed_in:
            remediation = f"Update to version {fixed_in} or later."

        return Finding(
            title=f"[WPScan] {title}",
            severity=severity,
            confidence=85,
            url=target_url,
            check_id=f"{check_prefix}_{vuln.get('id', 'unknown')}",
            category="wordpress",
            description=f"{title}\nType: {vuln_type}" if vuln_type else title,
            evidence=f"Fixed in: {fixed_in}" if fixed_in else "No fix version specified",
            remediation=remediation,
            references=references,
            metadata=vuln,
        )

    def _parse_extension(
        self, ext_data: dict, ext_type: str, target_url: str, output: ToolOutput
    ) -> None:
        """Parse a plugin/theme entry and add findings to output."""
        slug = ext_data.get("slug", "unknown")
        version = ext_data.get("version", {})
        ver_num = version.get("number", "unknown") if isinstance(version, dict) else str(version)
        outdated = ext_data.get("outdated", False)
        location = ext_data.get("location", "")

        # Extension version info
        if outdated:
            latest = ext_data.get("latest_version", "?")
            output.findings.append(Finding(
                title=f"Outdated WordPress {ext_type.title()}: {slug} (v{ver_num})",
                severity=Severity.MEDIUM,
                confidence=80,
                url=location or target_url,
                check_id=f"wpscan_{ext_type}_outdated_{slug}",
                category="wordpress",
                description=f"The {ext_type} '{slug}' is outdated. "
                            f"Installed: {ver_num}, Latest: {latest}.",
                evidence=f"{ext_type.title()}: {slug}, Version: {ver_num}, Latest: {latest}",
                remediation=f"Update {ext_type} '{slug}' to version {latest}.",
            ))

        # Extension vulnerabilities
        for vuln in ext_data.get("vulnerabilities", []):
            output.findings.append(self._parse_vulnerability(
                vuln, location or target_url, f"wpscan_{ext_type}_{slug}"
            ))
