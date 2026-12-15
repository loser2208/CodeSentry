"""OpenAI-compatible chat completions: OpenAI, Sarvam, vLLM, Ollama, OpenRouter, ..."""

from __future__ import annotations

import os
import re
import time

from .base import LLMResponse, post_json

_THINK = re.compile(r"<think>.*?</think>", re.S)


class OpenAICompatProvider:
    def __init__(
        self,
        model: str,
        base_url: str,
        api_key: str,
        *,
        extra_headers: dict[str, str] | None = None,
        supports_json_mode: bool = True,
        temperature: float = 0.0,
        timeout: float = 120.0,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.extra_headers = extra_headers or {}
        self.supports_json_mode = supports_json_mode
        self.temperature = temperature
        self.timeout = timeout

    def _complete(self, system: str, user: str, *, json_mode: bool, max_tokens: int) -> LLMResponse:
        body: dict = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "temperature": self.temperature,
            "max_tokens": max_tokens,
        }
        if json_mode and self.supports_json_mode:
            body["response_format"] = {"type": "json_object"}
        headers = {"Authorization": f"Bearer {self.api_key}", **self.extra_headers}
        t0 = time.perf_counter()
        data = post_json(f"{self.base_url}/chat/completions", headers, body, self.timeout)
        latency = time.perf_counter() - t0
        text = data["choices"][0]["message"].get("content") or ""
        text = _THINK.sub("", text).strip()  # reasoning models may inline their thinking
        usage = data.get("usage") or {}
        return LLMResponse(
            text=text,
            input_tokens=int(usage.get("prompt_tokens", 0)),
            output_tokens=int(usage.get("completion_tokens", 0)),
            latency_s=latency,
            model=self.model,
        )


def sarvam_provider(model: str = "sarvam-105b") -> OpenAICompatProvider:
    """Sarvam's chat completions API (https://docs.sarvam.ai). Uses the api-subscription-key header."""
    key = os.environ.get("SARVAM_API_KEY")
    if not key:
        raise SystemExit("Set SARVAM_API_KEY to use the Sarvam provider.")
    return OpenAICompatProvider(
        model=model,
        base_url=os.environ.get("SARVAM_BASE_URL", "https://api.sarvam.ai/v1"),
        api_key=key,
        extra_headers={"api-subscription-key": key},
        supports_json_mode=False,  # rely on prompt + parser repair instead
    )


def openai_provider(model: str) -> OpenAICompatProvider:
    key = os.environ.get("OPENAI_API_KEY")
    if not key:
        raise SystemExit("Set OPENAI_API_KEY (and optionally OPENAI_BASE_URL) to use the openai provider.")
    return OpenAICompatProvider(
        model=model,
        base_url=os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1"),
        api_key=key,
        supports_json_mode=os.environ.get("OPENAI_JSON_MODE", "1") != "0",
    )
