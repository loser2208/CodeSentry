"""Anthropic Messages API provider."""

from __future__ import annotations

import os
import time

from .base import LLMResponse, post_json


class AnthropicProvider:
    def __init__(self, model: str, api_key: str, *, temperature: float = 0.0, timeout: float = 120.0) -> None:
        self.model = model
        self.api_key = api_key
        self.temperature = temperature
        self.timeout = timeout

    def _complete(self, system: str, user: str, *, json_mode: bool, max_tokens: int) -> LLMResponse:
        body = {
            "model": self.model,
            "system": system,
            "messages": [{"role": "user", "content": user}],
            "max_tokens": max_tokens,
            "temperature": self.temperature,
        }
        headers = {"x-api-key": self.api_key, "anthropic-version": "2023-06-01"}
        t0 = time.perf_counter()
        data = post_json("https://api.anthropic.com/v1/messages", headers, body, self.timeout)
        latency = time.perf_counter() - t0
        text = "".join(block.get("text", "") for block in data.get("content", []) if block.get("type") == "text")
        usage = data.get("usage") or {}
        return LLMResponse(
            text=text.strip(),
            input_tokens=int(usage.get("input_tokens", 0)),
            output_tokens=int(usage.get("output_tokens", 0)),
            latency_s=latency,
            model=self.model,
            finish_reason="length" if data.get("stop_reason") == "max_tokens" else data.get("stop_reason"),
        )


def anthropic_provider(model: str) -> AnthropicProvider:
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        raise SystemExit("Set ANTHROPIC_API_KEY to use the anthropic provider.")
    return AnthropicProvider(model=model, api_key=key)
