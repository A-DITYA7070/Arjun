"""Nikto tool definition — web server vulnerability scanning."""

from __future__ import annotations

import json
from typing import Any

from arjun.core.config import ArjunConfig, ProxyConfig
from arjun.core.engine import Finding, Severity
from arjun.tools.definitions.base import BaseToolDef, ToolOutput


class NiktoTool(BaseToolDef):
    name = "nikto"
    binary = "nikto"
    output_format = "json"

    def __init__(self, config: ArjunConfig):
        self.config = config
        self.binary = config.tools.paths.get("nikto", "nikto")

    def build_command(
        self,
        args: dict[str, Any],
        proxy: ProxyConfig | None = None,
    ) -> list[str]:
        host = args["host"]
        cmd = [self.binary, "-h", host, "-Format", "json", "-o", "-"]

        if args.get("tuning"):
            cmd.extend(["-T", args["tuning"]])

        if proxy and proxy.enabled:
            cmd.extend(["-useproxy", proxy.url])

        return cmd

    def parse_output(self, stdout: str, stderr: str) -> ToolOutput:
        output = ToolOutput(tool_name=self.name, success=True)
        try:
            data = json.loads(stdout)
            vulns = data.get("vulnerabilities", [])
            if not vulns and isinstance(data, list):
                for entry in data:
                    vulns.extend(entry.get("vulnerabilities", []))

            for v in vulns:
                osvdb = v.get("OSVDB", "")
                output.findings.append(Finding(
                    title=f"[Nikto] {v.get('msg', 'Unknown')}",
                    severity=Severity.MEDIUM,
                    confidence=60,
                    url=v.get("url", ""),
                    check_id=f"nikto_{osvdb}" if osvdb else "nikto_finding",
                    description=v.get("msg", ""),
                    evidence=f"OSVDB: {osvdb}" if osvdb else "",
                    references=[f"https://osvdb.org/{osvdb}"] if osvdb else [],
                    metadata=v,
                ))
            output.raw_data = data
        except (json.JSONDecodeError, KeyError):
            output.raw_data = stdout
        return output
