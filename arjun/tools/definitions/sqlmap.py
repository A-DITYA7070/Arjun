"""Sqlmap tool definition — SQL injection testing."""

from __future__ import annotations

import json
from typing import Any

from arjun.core.config import ArjunConfig, ProxyConfig
from arjun.core.engine import Finding, Severity
from arjun.tools.definitions.base import BaseToolDef, ToolOutput


class SqlmapTool(BaseToolDef):
    name = "sqlmap"
    binary = "sqlmap"
    output_format = "json"

    def __init__(self, config: ArjunConfig):
        self.config = config
        self.binary = config.tools.paths.get("sqlmap", "sqlmap")

    def build_command(
        self,
        args: dict[str, Any],
        proxy: ProxyConfig | None = None,
    ) -> list[str]:
        cmd = [self.binary, "--batch", "--output-dir=/tmp/sqlmap-out"]

        if args.get("url"):
            cmd.extend(["-u", args["url"]])
        if args.get("request_file"):
            cmd.extend(["-r", args["request_file"]])
        if args.get("data"):
            cmd.extend(["--data", args["data"]])
        if args.get("level"):
            cmd.extend(["--level", str(args["level"])])
        if args.get("risk"):
            cmd.extend(["--risk", str(args["risk"])])
        if args.get("technique"):
            cmd.extend(["--technique", args["technique"]])

        if proxy and proxy.enabled:
            cmd.extend(["--proxy", proxy.url])

        if args.get("extra_flags"):
            cmd.extend(args["extra_flags"].split())

        return cmd

    def parse_output(self, stdout: str, stderr: str) -> ToolOutput:
        output = ToolOutput(tool_name=self.name, success=True)

        # sqlmap outputs results inline — parse for injection indicators
        combined = stdout + stderr
        if "is vulnerable" in combined.lower() or "injectable" in combined.lower():
            # Extract vulnerable parameters
            for line in combined.split("\n"):
                line_lower = line.strip().lower()
                if "parameter" in line_lower and (
                    "vulnerable" in line_lower or "injectable" in line_lower
                ):
                    output.findings.append(Finding(
                        title=f"[SQLMap] SQL Injection: {line.strip()[:100]}",
                        severity=Severity.CRITICAL,
                        confidence=90,
                        url="",
                        check_id="sqlmap_sqli",
                        description=line.strip(),
                        evidence=line.strip(),
                    ))

        output.raw_data = combined
        return output
