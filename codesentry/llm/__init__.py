"""LLM providers. `make_client` builds a cached, retrying client for any supported provider."""

from __future__ import annotations

from .base import LLMClient, LLMResponse
from .cache import ResponseCache

PROVIDERS = ("sarvam", "openai", "anthropic", "mock")


def make_client(
    provider: str,
    model: str | None = None,
    *,
    cache_path: str | None = ".codesentry_cache/responses.sqlite",
    reasoning_effort: str | None = None,
) -> LLMClient:
    if provider == "mock":
        from .mock import MockProvider

        p = MockProvider()
    elif provider == "sarvam":
        from .openai_compat import sarvam_provider

        p = sarvam_provider(model or "sarvam-105b", reasoning_effort or "low")
    elif provider == "openai":
        from .openai_compat import openai_provider

        if not model:
            raise SystemExit("--model is required for the openai provider")
        p = openai_provider(model, reasoning_effort)
    elif provider == "anthropic":
        from .anthropic import anthropic_provider

        if not model:
            raise SystemExit("--model is required for the anthropic provider")
        p = anthropic_provider(model)
    else:
        raise SystemExit(f"unknown provider {provider!r}; choose from {', '.join(PROVIDERS)}")
    cache = ResponseCache(cache_path) if cache_path else None
    return LLMClient(p, cache=cache)


__all__ = ["LLMClient", "LLMResponse", "ResponseCache", "make_client", "PROVIDERS"]
