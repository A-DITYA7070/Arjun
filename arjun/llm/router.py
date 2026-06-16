"""LLM Router — selects and manages the active provider."""

from __future__ import annotations

from typing import Any

from rich.console import Console

from arjun.core.config import ArjunConfig
from arjun.llm.providers.base import BaseLLMProvider, LLMResponse
from arjun.llm.providers.ollama import OllamaProvider
from arjun.llm.providers.openai_compat import OpenAICompatProvider


PROVIDER_MAP: dict[str, type] = {
    "ollama": OllamaProvider,
}

# All others go through OpenAI-compat
OPENAI_COMPAT_PROVIDERS = {"groq", "openai_compat", "lmstudio", "azure", "together", "vllm"}


class LLMRouter:
    """Routes LLM requests to the configured provider."""

    def __init__(self, config: ArjunConfig, console: Console | None = None):
        self.config = config
        self.console = console or Console()
        self._providers: dict[str, BaseLLMProvider] = {}
        self._active: str = config.llm.active_provider
        self._init_providers()

    def _init_providers(self) -> None:
        """Initialize configured providers."""
        for name, provider_cfg in self.config.llm.providers.items():
            if name in PROVIDER_MAP:
                self._providers[name] = PROVIDER_MAP[name](provider_cfg)
            elif name in OPENAI_COMPAT_PROVIDERS or name not in PROVIDER_MAP:
                self._providers[name] = OpenAICompatProvider(
                    provider_cfg, provider_name=name
                )

    @property
    def active_provider(self) -> BaseLLMProvider:
        if self._active not in self._providers:
            raise ValueError(
                f"Provider '{self._active}' not configured. "
                f"Available: {list(self._providers.keys())}"
            )
        return self._providers[self._active]

    def switch_provider(self, name: str) -> None:
        """Switch to a different LLM provider."""
        if name not in self._providers:
            raise ValueError(f"Provider '{name}' not configured.")
        self._active = name
        self.console.print(f"  LLM provider switched to: [cyan]{name}[/cyan]")

    async def complete(
        self,
        messages: list[dict[str, str]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float | None = None,
        max_tokens: int = 4096,
    ) -> LLMResponse:
        """Route completion to the active provider."""
        return await self.active_provider.complete(
            messages=messages,
            tools=tools,
            temperature=temperature,
            max_tokens=max_tokens,
        )

    async def health_check(self) -> bool:
        """Check if the active provider is available."""
        return await self.active_provider.health_check()

    async def close(self) -> None:
        for provider in self._providers.values():
            await provider.close()
