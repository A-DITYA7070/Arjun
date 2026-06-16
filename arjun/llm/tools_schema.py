"""Tool schemas exposed to the LLM for function-calling."""

from __future__ import annotations

SCANNER_TOOLS = [
    {
        "name": "run_ffuf",
        "description": "Run ffuf for directory/endpoint fuzzing against a target URL. Use FUZZ as the placeholder in the URL.",
        "parameters": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Target URL with FUZZ placeholder, e.g. https://target.com/FUZZ",
                },
                "wordlist": {
                    "type": "string",
                    "description": "Wordlist to use. Options: common-endpoints, api-endpoints, directories, raft-large",
                },
                "match_codes": {
                    "type": "string",
                    "description": "HTTP status codes to match, comma-separated. e.g. 200,301,302,403",
                },
                "extensions": {
                    "type": "string",
                    "description": "File extensions to fuzz, comma-separated. e.g. php,asp,html",
                },
                "rate": {
                    "type": "integer",
                    "description": "Requests per second rate limit",
                },
                "extra_flags": {
                    "type": "string",
                    "description": "Additional ffuf flags as a single string",
                },
            },
            "required": ["url"],
        },
    },
    {
        "name": "run_nuclei",
        "description": "Run nuclei vulnerability scanner with specific templates or tags against a target.",
        "parameters": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Target URL to scan",
                },
                "tags": {
                    "type": "string",
                    "description": "Template tags to use, comma-separated. e.g. cve,misconfig,exposure",
                },
                "severity": {
                    "type": "string",
                    "description": "Severity filter, comma-separated. e.g. medium,high,critical",
                },
                "templates": {
                    "type": "string",
                    "description": "Specific template paths, comma-separated",
                },
                "extra_flags": {
                    "type": "string",
                    "description": "Additional nuclei flags",
                },
            },
            "required": ["target"],
        },
    },
    {
        "name": "run_dirsearch",
        "description": "Run dirsearch for directory brute-forcing with recursive scanning.",
        "parameters": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Target URL",
                },
                "extensions": {
                    "type": "string",
                    "description": "Extensions to scan, comma-separated",
                },
                "recursive": {
                    "type": "boolean",
                    "description": "Enable recursive scanning",
                },
                "wordlist": {
                    "type": "string",
                    "description": "Custom wordlist path",
                },
            },
            "required": ["url"],
        },
    },
    {
        "name": "run_nikto",
        "description": "Run nikto web server scanner for known vulnerabilities and misconfigurations.",
        "parameters": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "Target host URL",
                },
                "tuning": {
                    "type": "string",
                    "description": "Nikto tuning options (e.g. 1-9, a-c)",
                },
            },
            "required": ["host"],
        },
    },
    {
        "name": "run_nmap",
        "description": "Run nmap for port scanning and service detection.",
        "parameters": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Target host/IP",
                },
                "ports": {
                    "type": "string",
                    "description": "Port range, e.g. 1-1000 or 80,443,8080",
                },
                "scripts": {
                    "type": "string",
                    "description": "NSE scripts to run, comma-separated",
                },
                "flags": {
                    "type": "string",
                    "description": "Additional nmap flags",
                },
            },
            "required": ["target"],
        },
    },
    {
        "name": "run_wpscan",
        "description": "Run WPScan WordPress vulnerability scanner. Enumerates plugins, themes, users, and checks for known vulnerabilities. Only use this on WordPress targets.",
        "parameters": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Target WordPress URL, e.g. https://target.com",
                },
                "enumerate": {
                    "type": "string",
                    "description": "Enumeration options: vp (vuln plugins), ap (all plugins), vt (vuln themes), at (all themes), u (users), dbe (db exports), cb (config backups). Comma-separated.",
                },
                "detection_mode": {
                    "type": "string",
                    "description": "Detection mode: passive, aggressive, or mixed",
                },
                "plugins_detection": {
                    "type": "string",
                    "description": "Plugin detection mode: passive, aggressive, or mixed",
                },
                "force": {
                    "type": "boolean",
                    "description": "Force scan even if target doesn't look like WordPress",
                },
                "stealthy": {
                    "type": "boolean",
                    "description": "Use stealthy mode with random delays",
                },
                "wordlist": {
                    "type": "string",
                    "description": "Password wordlist path for brute-force attack on wp-login",
                },
                "usernames": {
                    "type": "string",
                    "description": "Comma-separated usernames for password attack",
                },
                "extra_flags": {
                    "type": "string",
                    "description": "Additional wpscan flags",
                },
            },
            "required": ["url"],
        },
    },
    {
        "name": "run_custom_tool",
        "description": "Run any custom command-line security tool.",
        "parameters": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "Full command to execute",
                },
                "reason": {
                    "type": "string",
                    "description": "Why this tool is being run",
                },
            },
            "required": ["command", "reason"],
        },
    },
]
