"""Custom tool definition — run arbitrary security tools."""

from __future__ import annotations

import shlex
from typing import Any

from arjun.core.config import ArjunConfig, ProxyConfig
from arjun.core.engine import Finding, Severity
from arjun.tools.definitions.base import BaseToolDef, ToolOutput


class CustomTool(BaseToolDef):
    name = "custom"
    binary = ""
    output_format = "raw"

    def __init__(self, config: ArjunConfig):
        self.config = config

    def is_installed(self) -> bool:
        return True  # Custom commands are validated at runtime

    def build_command(
        self,
        args: dict[str, Any],
        proxy: ProxyConfig | None = None,
    ) -> list[str]:
        command = args.get("command", "")
        return shlex.split(command)

    def parse_output(self, stdout: str, stderr: str) -> ToolOutput:
        output = ToolOutput(tool_name=self.name, success=True)
        output.raw_data = {"stdout": stdout, "stderr": stderr}
        return output
