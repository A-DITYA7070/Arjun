"""Tool registry — discovers and manages available tool definitions."""

from __future__ import annotations

from typing import Any

from arjun.core.config import ArjunConfig
from arjun.tools.definitions.base import BaseToolDef


class ToolRegistry:
    """Registry for external security tools."""

    def __init__(self, config: ArjunConfig):
        self.config = config
        self.tools: dict[str, BaseToolDef] = {}
        self._register_builtin_tools()

    def _register_builtin_tools(self) -> None:
        """Register all built-in tool definitions."""
        from arjun.tools.definitions.ffuf import FfufTool
        from arjun.tools.definitions.nuclei import NucleiTool
        from arjun.tools.definitions.dirsearch import DirsearchTool
        from arjun.tools.definitions.nikto import NiktoTool
        from arjun.tools.definitions.nmap import NmapTool
        from arjun.tools.definitions.sqlmap import SqlmapTool
        from arjun.tools.definitions.wpscan import WpscanTool
        from arjun.tools.definitions.custom import CustomTool

        tools = [
            FfufTool(self.config),
            NucleiTool(self.config),
            DirsearchTool(self.config),
            NiktoTool(self.config),
            NmapTool(self.config),
            SqlmapTool(self.config),
            WpscanTool(self.config),
            CustomTool(self.config),
        ]
        for t in tools:
            self.register(t)

    def register(self, tool: BaseToolDef) -> None:
        """Register a tool definition."""
        self.tools[tool.name] = tool

    def get(self, name: str) -> BaseToolDef | None:
        return self.tools.get(name)

    def list_installed(self) -> list[str]:
        return [name for name, t in self.tools.items() if t.is_installed()]

    def list_all(self) -> list[str]:
        return list(self.tools.keys())
