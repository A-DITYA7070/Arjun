"""Dirsearch tool definition — directory brute-forcing."""

from __future__ import annotations

import json
from typing import Any

from arjun.core.config import ArjunConfig, ProxyConfig
from arjun.core.engine import Finding, Severity
from arjun.tools.definitions.base import BaseToolDef, ToolOutput


class DirsearchTool(BaseToolDef):
    name = "dirsearch"
    binary = "dirsearch"
    output_format = "json"

    def __init__(self, config: ArjunConfig):
        self.config = config
        self.binary = config.tools.paths.get("dirsearch", "dirsearch")

    def build_command(
        self,
        args: dict[str, Any],
        proxy: ProxyConfig | None = None,
    ) -> list[str]:
        url = args["url"]
        cmd = [self.binary, "-u", url, "--format", "json", "-q"]

        if args.get("extensions"):
            cmd.extend(["-e", args["extensions"]])

        if args.get("recursive"):
            cmd.append("-r")

        if args.get("wordlist"):
            cmd.extend(["-w", args["wordlist"]])

        if proxy and proxy.enabled:
            cmd.extend(["--proxy", proxy.url])

        return cmd

    def parse_output(self, stdout: str, stderr: str) -> ToolOutput:
        output = ToolOutput(tool_name=self.name, success=True)
        try:
            data = json.loads(stdout)
            results = data if isinstance(data, list) else data.get("results", [])
            for r in results:
                status = r.get("status", 0)
                path = r.get("path", r.get("url", ""))
                output.findings.append(Finding(
                    title=f"Directory found: {path}",
                    severity=Severity.INFO,
                    confidence=65,
                    url=path,
                    check_id="dirsearch_discovery",
                    description=f"dirsearch found path with status {status}",
                    evidence=f"Status: {status}, Size: {r.get('content-length', 'N/A')}",
                    metadata=r,
                ))
            output.raw_data = data
        except (json.JSONDecodeError, KeyError):
            output.raw_data = stdout
        return output
