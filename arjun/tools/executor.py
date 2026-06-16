"""Tool process executor — spawns, monitors, and captures tool output."""

from __future__ import annotations

import asyncio
import os
from typing import Any

from rich.console import Console

from arjun.core.config import ArjunConfig
from arjun.tools.definitions.base import BaseToolDef, ToolOutput
from arjun.tools.registry import ToolRegistry


class ToolExecutor:
    """Manages execution of external security tools."""

    def __init__(self, config: ArjunConfig, console: Console | None = None):
        self.config = config
        self.console = console or Console()
        self.registry = ToolRegistry(config)
        self._semaphore = asyncio.Semaphore(config.tools.max_concurrent)

    async def run(self, tool_name: str, args: dict[str, Any]) -> ToolOutput:
        """Execute a tool and return parsed output."""
        # Normalize tool name (strip run_ prefix if present from LLM calls)
        clean_name = tool_name.replace("run_", "")

        tool_def = self.registry.get(clean_name)
        if not tool_def:
            return ToolOutput(
                tool_name=clean_name,
                success=False,
                error=f"Tool '{clean_name}' not registered",
            )

        if not tool_def.is_installed():
            return ToolOutput(
                tool_name=clean_name,
                success=False,
                error=f"Tool '{clean_name}' binary not found: {tool_def.binary}",
            )

        proxy = self.config.proxy if self.config.tools.proxy_all else None
        cmd = tool_def.build_command(args, proxy)

        self.console.print(f"    [dim]$ {' '.join(cmd)}[/dim]")

        async with self._semaphore:
            return await self._execute(tool_def, cmd)

    async def _execute(self, tool_def: BaseToolDef, cmd: list[str]) -> ToolOutput:
        """Spawn subprocess and capture output."""
        try:
            env = os.environ.copy()
            # Ensure proxy env vars are set for tools that respect them
            if self.config.tools.proxy_all and self.config.proxy.url:
                env["HTTP_PROXY"] = self.config.proxy.url
                env["HTTPS_PROXY"] = self.config.proxy.url
                env["http_proxy"] = self.config.proxy.url
                env["https_proxy"] = self.config.proxy.url

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )

            try:
                stdout_bytes, stderr_bytes = await asyncio.wait_for(
                    process.communicate(),
                    timeout=self.config.tools.timeout,
                )
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()
                return ToolOutput(
                    tool_name=tool_def.name,
                    success=False,
                    error=f"Tool timed out after {self.config.tools.timeout}s",
                )

            stdout = stdout_bytes.decode("utf-8", errors="replace")
            stderr = stderr_bytes.decode("utf-8", errors="replace")

            output = tool_def.parse_output(stdout, stderr)
            output.return_code = process.returncode or 0
            output.success = process.returncode == 0
            output.stdout = stdout
            output.stderr = stderr
            return output

        except FileNotFoundError:
            return ToolOutput(
                tool_name=tool_def.name,
                success=False,
                error=f"Binary not found: {tool_def.binary}",
            )
        except Exception as e:
            return ToolOutput(
                tool_name=tool_def.name,
                success=False,
                error=str(e),
            )

    def list_available(self) -> list[dict[str, Any]]:
        """List all registered tools and their installation status."""
        return [
            {
                "name": name,
                "installed": tool.is_installed(),
                "binary": tool.binary,
                "required": tool.required,
            }
            for name, tool in self.registry.tools.items()
        ]
