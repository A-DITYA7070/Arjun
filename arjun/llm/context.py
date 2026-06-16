"""Builds context strings from scan state for LLM prompts."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from arjun.core.engine import Finding
    from arjun.core.transport import Response


def build_response_details(responses: dict[str, "Response"]) -> str:
    """Build a summary of HTTP responses for LLM context."""
    parts = []
    for url, resp in responses.items():
        header_lines = "\n".join(f"    {k}: {v}" for k, v in resp.headers.items())
        parts.append(
            f"### {url}\n"
            f"  Status: {resp.status_code}\n"
            f"  Content-Type: {resp.headers.get('content-type', 'N/A')}\n"
            f"  Server: {resp.headers.get('server', 'N/A')}\n"
            f"  Headers:\n{header_lines}\n"
        )
    return "\n".join(parts)


def build_findings_summary(findings: list["Finding"]) -> str:
    """Build a concise summary of findings for LLM context."""
    if not findings:
        return "No findings yet."

    parts = []
    for i, f in enumerate(findings):
        parts.append(
            f"{i+1}. [{f.severity.value.upper()}] {f.title} — {f.url} "
            f"(confidence: {f.confidence}/100)"
        )
    return "\n".join(parts)


def build_finding_detail(finding: "Finding") -> dict:
    """Convert a Finding to a dict for JSON serialization in prompts."""
    return {
        "title": finding.title,
        "severity": finding.severity.value,
        "confidence": finding.confidence,
        "url": finding.url,
        "check_id": finding.check_id,
        "description": finding.description,
        "evidence": finding.evidence,
        "headers": finding.raw_headers,
    }
