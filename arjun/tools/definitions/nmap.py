"""Nmap tool definition — port scanning and service detection."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

from arjun.core.config import ArjunConfig, ProxyConfig
from arjun.core.engine import Finding, Severity
from arjun.tools.definitions.base import BaseToolDef, ToolOutput


class NmapTool(BaseToolDef):
    name = "nmap"
    binary = "nmap"
    output_format = "xml"

    def __init__(self, config: ArjunConfig):
        self.config = config
        self.binary = config.tools.paths.get("nmap", "nmap")

    def build_command(
        self,
        args: dict[str, Any],
        proxy: ProxyConfig | None = None,
    ) -> list[str]:
        target = args["target"]
        cmd = [self.binary, target, "-oX", "-"]

        if args.get("ports"):
            cmd.extend(["-p", args["ports"]])

        if args.get("scripts"):
            cmd.extend(["--script", args["scripts"]])

        if args.get("flags"):
            cmd.extend(args["flags"].split())

        # nmap uses --proxies for proxy support
        if proxy and proxy.enabled:
            cmd.extend(["--proxies", f"http://{proxy.host}:{proxy.port}"])

        return cmd

    def parse_output(self, stdout: str, stderr: str) -> ToolOutput:
        output = ToolOutput(tool_name=self.name, success=True)
        try:
            root = ET.fromstring(stdout)
            for host in root.findall(".//host"):
                addr_el = host.find("address")
                addr = addr_el.get("addr", "unknown") if addr_el is not None else "unknown"
                for port_el in host.findall(".//port"):
                    portid = port_el.get("portid", "")
                    protocol = port_el.get("protocol", "tcp")
                    state_el = port_el.find("state")
                    state = state_el.get("state", "unknown") if state_el is not None else "unknown"
                    service_el = port_el.find("service")
                    service_name = service_el.get("name", "") if service_el is not None else ""
                    product = service_el.get("product", "") if service_el is not None else ""
                    version = service_el.get("version", "") if service_el is not None else ""

                    if state == "open":
                        svc_str = f"{service_name}"
                        if product:
                            svc_str += f" ({product} {version})"

                        output.findings.append(Finding(
                            title=f"Open port: {addr}:{portid}/{protocol} — {svc_str}",
                            severity=Severity.INFO,
                            confidence=95,
                            url=f"{addr}:{portid}",
                            check_id=f"nmap_port_{portid}",
                            description=f"Port {portid}/{protocol} is open running {svc_str}",
                            evidence=f"State: {state}, Service: {svc_str}",
                        ))

                # Parse script output
                for script_el in host.findall(".//script"):
                    script_id = script_el.get("id", "")
                    script_output = script_el.get("output", "")
                    output.findings.append(Finding(
                        title=f"[Nmap Script] {script_id}",
                        severity=Severity.INFO,
                        confidence=70,
                        url=addr,
                        check_id=f"nmap_script_{script_id}",
                        description=script_output[:500],
                        evidence=script_output[:200],
                    ))

            output.raw_data = stdout
        except ET.ParseError:
            output.raw_data = stdout
        return output
