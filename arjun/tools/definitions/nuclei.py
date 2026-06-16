"""Nuclei tool definition — template-based vulnerability scanning."""

from __future__ import annotations

import json
from typing import Any

from arjun.core.config import ArjunConfig, ProxyConfig
from arjun.core.engine import Finding, Severity
from arjun.tools.definitions.base import BaseToolDef, ToolOutput


NUCLEI_SEVERITY_MAP = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


class NucleiTool(BaseToolDef):
    name = "nuclei"
    binary = "nuclei"
    required = True
    output_format = "json"

    def __init__(self, config: ArjunConfig):
        self.config = config
        self.binary = config.tools.paths.get("nuclei", "nuclei")

    def build_command(
        self,
        args: dict[str, Any],
        proxy: ProxyConfig | None = None,
    ) -> list[str]:
        target = args["target"]

        cmd = [
            self.binary,
            "-u", target,
            "-jsonl",
            "-silent",
            "-no-color",
        ]

        if args.get("tags"):
            cmd.extend(["-tags", args["tags"]])

        if args.get("severity"):
            cmd.extend(["-severity", args["severity"]])
        else:
            severities = ",".join(self.config.tools.nuclei.severity_filter)
            cmd.extend(["-severity", severities])

        if args.get("templates"):
            for tmpl in args["templates"].split(","):
                cmd.extend(["-t", tmpl.strip()])
        elif self.config.tools.nuclei.templates_path:
            cmd.extend(["-t", self.config.tools.nuclei.templates_path])

        rate = args.get("rate_limit", self.config.tools.nuclei.rate_limit)
        cmd.extend(["-rl", str(rate)])

        if proxy and proxy.enabled:
            cmd.extend(["-proxy", proxy.url])

        if args.get("extra_flags"):
            cmd.extend(args["extra_flags"].split())

        return cmd

    def parse_output(self, stdout: str, stderr: str) -> ToolOutput:
        output = ToolOutput(tool_name=self.name, success=True)

        for line in stdout.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                severity_str = data.get("info", {}).get("severity", "info").lower()
                severity = NUCLEI_SEVERITY_MAP.get(severity_str, Severity.INFO)

                template_id = data.get("template-id", "unknown")
                matched_at = data.get("matched-at", data.get("host", ""))
                name = data.get("info", {}).get("name", template_id)
                description = data.get("info", {}).get("description", "")
                reference = data.get("info", {}).get("reference", [])
                if isinstance(reference, str):
                    reference = [reference]

                matcher_name = data.get("matcher-name", "")
                extracted = data.get("extracted-results", [])
                evidence_parts = []
                if matcher_name:
                    evidence_parts.append(f"Matcher: {matcher_name}")
                if extracted:
                    evidence_parts.append(f"Extracted: {', '.join(str(e) for e in extracted)}")

                output.findings.append(Finding(
                    title=f"[Nuclei] {name}",
                    severity=severity,
                    confidence=80,
                    url=matched_at,
                    check_id=f"nuclei_{template_id}",
                    description=description,
                    evidence="; ".join(evidence_parts) if evidence_parts else f"Template: {template_id}",
                    references=reference if reference else [],
                    nuclei_validated=True,
                    nuclei_template_id=template_id,
                    metadata=data,
                ))

            except json.JSONDecodeError:
                continue

        output.raw_data = stdout
        return output

    def build_validation_command(
        self,
        target: str,
        template_ids: list[str],
        proxy: ProxyConfig | None = None,
    ) -> list[str]:
        """Build command for cross-validation of specific findings."""
        cmd = [
            self.binary,
            "-u", target,
            "-jsonl",
            "-silent",
            "-no-color",
        ]

        for tid in template_ids:
            cmd.extend(["-id", tid])

        if proxy and proxy.enabled:
            cmd.extend(["-proxy", proxy.url])

        return cmd
