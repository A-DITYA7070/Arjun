"""OpenAI-compatible LLM provider — works with Groq, LM Studio, vLLM, Azure, etc."""

from __future__ import annotations

from typing import Any

import httpx

from arjun.core.config import LLMProviderConfig
from arjun.llm.providers.base import BaseLLMProvider, LLMResponse


class OpenAICompatProvider(BaseLLMProvider):
    """Provider for any OpenAI-compatible API endpoint."""

    name = "openai_compat"

    def __init__(self, config: LLMProviderConfig, provider_name: str = "openai_compat"):
        self.name = provider_name
        self.base_url = config.base_url.rstrip("/")
        self.model = config.model
        self.api_key = config.api_key
        self.temperature = config.temperature
        self._client = httpx.AsyncClient(
            timeout=120.0,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
        )

    async def complete(
        self,
        messages: list[dict[str, str]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float | None = None,
        max_tokens: int = 4096,
    ) -> LLMResponse:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature or self.temperature,
            "max_tokens": max_tokens,
        }

        if tools:
            # Convert to OpenAI function-calling format
            payload["tools"] = [
                {
                    "type": "function",
                    "function": t,
                }
                for t in tools
            ]
            payload["tool_choice"] = "auto"

        resp = await self._client.post(
            f"{self.base_url}/chat/completions",
            json=payload,
        )
        resp.raise_for_status()
        data = resp.json()

        choice = data["choices"][0]
        message = choice["message"]

        tool_calls = []
        if message.get("tool_calls"):
            import json
            for tc in message["tool_calls"]:
                args = tc["function"].get("arguments", "{}")
                if isinstance(args, str):
                    args = json.loads(args)
                tool_calls.append({
                    "tool": tc["function"]["name"],
                    "args": args,
                })

        usage = data.get("usage", {})

        return LLMResponse(
            content=message.get("content", "") or "",
            tool_calls=tool_calls,
            model=data.get("model", self.model),
            usage={
                "prompt_tokens": usage.get("prompt_tokens", 0),
                "completion_tokens": usage.get("completion_tokens", 0),
            },
            raw=data,
        )

    async def health_check(self) -> bool:
        try:
            resp = await self._client.get(f"{self.base_url}/models")
            return resp.status_code == 200
        except Exception:
            return False

    async def close(self) -> None:
        await self._client.aclose()
