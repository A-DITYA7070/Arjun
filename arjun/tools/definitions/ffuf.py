"""ffuf tool definition — directory/endpoint fuzzing."""

from __future__ import annotations

import json
from typing import Any

from arjun.core.config import ArjunConfig, ProxyConfig
from arjun.core.engine import Finding, Severity
from arjun.tools.definitions.base import BaseToolDef, ToolOutput


WORDLIST_MAP = {
    "common-endpoints": "wordlists/common-endpoints.txt",
    "api-endpoints": "wordlists/api-endpoints.txt",
    "directories": "wordlists/directories.txt",
    "raft-large": "wordlists/raft-large.txt",
}


class FfufTool(BaseToolDef):
    name = "ffuf"
    binary = "ffuf"
    output_format = "json"

    def __init__(self, config: ArjunConfig):
        self.config = config
        binary_path = config.tools.paths.get("ffuf", "ffuf")
        self.binary = binary_path

    def build_command(
        self,
        args: dict[str, Any],
        proxy: ProxyConfig | None = None,
    ) -> list[str]:
        url = args["url"]
        wordlist = args.get("wordlist", self.config.tools.ffuf.default_wordlist)

        # Resolve wordlist aliases
        if wordlist in WORDLIST_MAP:
            wordlist = WORDLIST_MAP[wordlist]

        cmd = [
            self.binary,
            "-u", url,
            "-w", wordlist,
            "-o", "-",
            "-of", "json",
            "-s",  # silent mode
        ]

        match_codes = args.get("match_codes")
        if match_codes:
            cmd.extend(["-mc", str(match_codes)])
        else:
            codes = ",".join(str(c) for c in self.config.tools.ffuf.match_codes)
            cmd.extend(["-mc", codes])

        rate = args.get("rate", self.config.tools.ffuf.rate)
        cmd.extend(["-rate", str(rate)])

        if args.get("extensions"):
            cmd.extend(["-e", args["extensions"]])

        if proxy and proxy.enabled:
            cmd.extend(["-x", proxy.url])

        if args.get("extra_flags"):
            cmd.extend(args["extra_flags"].split())

        return cmd

    def parse_output(self, stdout: str, stderr: str) -> ToolOutput:
        output = ToolOutput(tool_name=self.name, success=True)

        try:
            data = json.loads(stdout)
            results = data.get("results", [])

            for r in results:
                output.findings.append(Finding(
                    title=f"Discovered endpoint: {r.get('url', 'N/A')}",
                    severity=Severity.INFO,
                    confidence=70,
                    url=r.get("url", ""),
                    check_id="ffuf_discovery",
                    description=(
                        f"ffuf discovered endpoint with status {r.get('status', 'N/A')}, "
                        f"length {r.get('length', 'N/A')}, words {r.get('words', 'N/A')}"
                    ),
                    evidence=f"Status: {r.get('status')}, Length: {r.get('length')}",
                    metadata=r,
                ))

            output.raw_data = data
        except (json.JSONDecodeError, KeyError):
            output.raw_data = stdout

        return output
