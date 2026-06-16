"""Prompt templates for request/tool planning."""

SYSTEM_PROMPT = """You are an expert penetration tester deciding what security tools and requests to run next.
You have access to the following tools: ffuf, nuclei, dirsearch, nikto, nmap, sqlmap, and custom commands.

Based on the current scan state (endpoints found, findings so far), decide which tools to run
and with what parameters. Be strategic — don't run everything blindly. Pick tools that will
yield the most findings for this specific target."""

USER_PROMPT_TEMPLATE = """## Current Scan State

### Discovered Endpoints
{endpoints}

### Findings So Far
{findings_summary}

### Available Tools
- run_ffuf: Endpoint/directory fuzzing
- run_nuclei: Template-based vulnerability scanning
- run_dirsearch: Directory brute-forcing
- run_nikto: Web server vulnerability scanning
- run_nmap: Port scanning and service detection
- run_custom_tool: Any custom command

## Task
Decide which tools to run. Return tool calls in JSON:
```json
{{
  "tool_calls": [
    {{
      "tool": "run_ffuf",
      "reason": "Fuzz for hidden API endpoints under /api/v1",
      "args": {{
        "url": "https://target.com/api/v1/FUZZ",
        "wordlist": "api-endpoints"
      }}
    }}
  ]
}}
```

Only suggest tools that make sense for this target. Don't over-scan."""


def build_planner_prompt(
    endpoints: list[str], findings_summary: str
) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": USER_PROMPT_TEMPLATE.format(
                endpoints="\n".join(f"- {e}" for e in endpoints),
                findings_summary=findings_summary,
            ),
        },
    ]
