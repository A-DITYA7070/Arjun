"""LLM-powered analysis brain — orchestrates all LLM advisory tasks."""

from __future__ import annotations

import json
from typing import Any

from rich.console import Console

from arjun.core.config import ArjunConfig
from arjun.core.engine import Finding, Severity
from arjun.core.transport import Response
from arjun.llm.router import LLMRouter
from arjun.llm.context import build_response_details, build_findings_summary, build_finding_detail
from arjun.llm.prompts.recon_advisor import build_recon_prompt
from arjun.llm.prompts.confidence_scorer import build_scoring_prompt
from arjun.llm.prompts.manual_advisor import build_manual_prompt
from arjun.llm.prompts.request_planner import build_planner_prompt
from arjun.llm.tools_schema import SCANNER_TOOLS


class AnalysisBrain:
    """LLM-powered analysis engine with rule-based fallback."""

    def __init__(
        self,
        config: ArjunConfig,
        llm_router: LLMRouter,
        console: Console | None = None,
    ):
        self.config = config
        self.llm = llm_router
        self.console = console or Console()
        self._llm_available: bool | None = None

    async def _is_llm_available(self) -> bool:
        if self._llm_available is None:
            self._llm_available = await self.llm.health_check()
        return self._llm_available

    async def _llm_or_fallback(self, llm_fn, fallback_fn, *args, **kwargs):
        """Try LLM, fall back to rules if unavailable."""
        if await self._is_llm_available():
            try:
                return await llm_fn(*args, **kwargs)
            except Exception as e:
                self.console.print(f"    [yellow]LLM error: {e}, using fallback[/yellow]")
                if self.config.llm.fallback_to_rules:
                    return fallback_fn(*args, **kwargs)
                raise
        elif self.config.llm.fallback_to_rules:
            return fallback_fn(*args, **kwargs)
        return None

    # ── Recon Advisor ──

    async def advise_recon(
        self,
        endpoints: list[str],
        responses: dict[str, Response],
    ) -> list[dict[str, Any]]:
        return await self._llm_or_fallback(
            self._llm_advise_recon,
            self._rule_advise_recon,
            endpoints,
            responses,
        )

    async def _llm_advise_recon(
        self, endpoints: list[str], responses: dict[str, Response]
    ) -> list[dict[str, Any]]:
        details = build_response_details(responses)
        messages = build_recon_prompt(endpoints, details)
        resp = await self.llm.complete(messages)
        try:
            data = resp.parse_json()
            return data.get("test_cases", [])
        except (json.JSONDecodeError, AttributeError):
            return []

    def _rule_advise_recon(
        self, endpoints: list[str], responses: dict[str, Response]
    ) -> list[dict[str, Any]]:
        advice = []
        for url, resp in responses.items():
            if resp.is_html:
                advice.append({"endpoint": url, "test": "Check for XSS in input fields", "priority": "high"})
            if resp.is_json:
                advice.append({"endpoint": url, "test": "Test for IDOR/auth bypass on API", "priority": "high"})
        return advice

    # ── Tool Call Planner ──

    async def plan_tool_calls(
        self,
        endpoints: list[str],
        responses: dict[str, Response],
        findings_so_far: list[Finding],
    ) -> list[dict[str, Any]]:
        return await self._llm_or_fallback(
            self._llm_plan_tools,
            self._rule_plan_tools,
            endpoints,
            responses,
            findings_so_far,
        )

    async def _llm_plan_tools(
        self,
        endpoints: list[str],
        responses: dict[str, Response],
        findings_so_far: list[Finding],
    ) -> list[dict[str, Any]]:
        summary = build_findings_summary(findings_so_far)
        messages = build_planner_prompt(endpoints, summary)
        resp = await self.llm.complete(messages, tools=SCANNER_TOOLS)

        # If the model used function-calling
        if resp.tool_calls:
            return resp.tool_calls

        # Otherwise parse JSON from content
        try:
            data = resp.parse_json()
            return data.get("tool_calls", [])
        except (json.JSONDecodeError, AttributeError):
            return []

    def _rule_plan_tools(
        self,
        endpoints: list[str],
        responses: dict[str, Response],
        findings_so_far: list[Finding],
    ) -> list[dict[str, Any]]:
        # Default: run nuclei broad scan (always mandatory anyway)
        return []

    # ── Confidence Scorer ──

    async def score_findings(self, findings: list[Finding]) -> list[Finding]:
        return await self._llm_or_fallback(
            self._llm_score, self._rule_score, findings
        )

    async def _llm_score(self, findings: list[Finding]) -> list[Finding]:
        if not findings:
            return findings

        findings_data = [build_finding_detail(f) for f in findings]
        findings_json = json.dumps(findings_data, indent=2)
        messages = build_scoring_prompt(findings_json)
        resp = await self.llm.complete(messages)

        try:
            data = resp.parse_json()
            scored = data.get("scored_findings", [])

            for item in scored:
                idx = item.get("index", -1)
                if 0 <= idx < len(findings):
                    findings[idx].confidence = item.get("confidence", findings[idx].confidence)
                    adj = item.get("adjusted_severity")
                    if adj and item.get("severity_adjustment") != "none":
                        try:
                            findings[idx].severity = Severity(adj)
                        except ValueError:
                            pass
        except (json.JSONDecodeError, AttributeError):
            pass

        return findings

    def _rule_score(self, findings: list[Finding]) -> list[Finding]:
        # Simple rule: just return as-is, rule engine already scored during checks
        return findings

    # ── Manual Test Advisor ──

    async def advise_manual_tests(
        self,
        endpoints: list[str],
        findings: list[Finding],
    ) -> list[dict[str, str]]:
        return await self._llm_or_fallback(
            self._llm_manual, self._rule_manual, endpoints, findings
        )

    async def _llm_manual(
        self, endpoints: list[str], findings: list[Finding]
    ) -> list[dict[str, str]]:
        summary = build_findings_summary(findings)
        messages = build_manual_prompt(endpoints, summary)
        resp = await self.llm.complete(messages)
        try:
            data = resp.parse_json()
            return data.get("manual_tests", [])
        except (json.JSONDecodeError, AttributeError):
            return []

    def _rule_manual(
        self, endpoints: list[str], findings: list[Finding]
    ) -> list[dict[str, str]]:
        return [
            {
                "title": "Test business logic flows",
                "category": "business_logic",
                "priority": "high",
                "steps": "Identify key workflows and test for logic bypasses",
            },
            {
                "title": "Test session management",
                "category": "session",
                "priority": "high",
                "steps": "Check session fixation, logout invalidation, concurrent sessions",
            },
        ]
