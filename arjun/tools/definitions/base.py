"""Base tool definition interface."""

from __future__ import annotations

import shutil
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from arjun.core.config import ProxyConfig
from arjun.core.engine import Finding


@dataclass
class ToolOutput:
    """Unified output from any external tool."""
    tool_name: str
    success: bool
    return_code: int = 0
    stdout: str = ""
    stderr: str = ""
    findings: list[Finding] = field(default_factory=list)
    raw_data: Any = None
    error: str = ""


class BaseToolDef(ABC):
    """Interface all tool definitions must implement."""

    name: str = ""
    binary: str = ""
    required: bool = False
    output_format: str = "json"  # json, xml, csv, raw

    def is_installed(self) -> bool:
        """Check if the tool binary is available on PATH."""
        return shutil.which(self.binary) is not None

    @abstractmethod
    def build_command(
        self,
        args: dict[str, Any],
        proxy: ProxyConfig | None = None,
    ) -> list[str]:
        """Build the command-line arguments for this tool."""
        ...

    @abstractmethod
    def parse_output(self, stdout: str, stderr: str) -> ToolOutput:
        """Parse tool output into unified format with findings."""
        ...

    def get_llm_schema(self) -> dict[str, Any]:
        """Return the tool schema for LLM function-calling."""
        return {
            "name": f"run_{self.name}",
            "description": f"Run {self.name} security tool",
            "parameters": {
                "type": "object",
                "properties": {},
                "required": [],
            },
        }
