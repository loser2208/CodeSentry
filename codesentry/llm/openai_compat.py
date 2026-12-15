"""OpenAI-compatible chat completions: OpenAI, Sarvam, vLLM, Ollama, OpenRouter, ..."""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from .base import LLMResponse, post_json

_THINK_CLOSED = re.compile(r"<think>.*?</think>", re.S)
_THINK_OPEN = re.compile(r"<think>.*\Z", re.S)  # reply cut off while still thinking

# reasoning_effort values understood by --reasoning-effort; "off" sends JSON null,
# which disables thinking on Sarvam's sarvam-105b
REASONING_LEVELS = ("off", "low", "medium", "high", "max")


def strip_thinking(text: str) -> str:
    text = _THINK_CLOSED.sub("", text)
    return _THINK_OPEN.sub("", text).strip()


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
        timeout: float = 180.0,
        reasoning_effort: str | None = None,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.extra_headers = extra_headers or {}
        self.supports_json_mode = supports_json_mode
        self.temperature = temperature
        self.timeout = timeout
        self.reasoning_effort = reasoning_effort
        self.debug_dir = os.environ.get("CODESENTRY_DEBUG_DIR")

    def fingerprint(self) -> str:
        """Everything that changes the reply; part of the cache key."""
        return f"{self.base_url}|{self.model}|t={self.temperature}|json={self.supports_json_mode}|re={self.reasoning_effort}"

    def _complete(self, system: str, user: str, *, json_mode: bool, max_tokens: int) -> LLMResponse:
        body: dict = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "temperature": self.temperature,
            "max_tokens": max_tokens,
        }
        if json_mode and self.supports_json_mode:
            body["response_format"] = {"type": "json_object"}
        if self.reasoning_effort is not None:
            body["reasoning_effort"] = None if self.reasoning_effort == "off" else self.reasoning_effort
        headers = {"Authorization": f"Bearer {self.api_key}", **self.extra_headers}
        t0 = time.perf_counter()
        data = post_json(f"{self.base_url}/chat/completions", headers, body, self.timeout)
        latency = time.perf_counter() - t0
        if self.debug_dir:
            d = Path(self.debug_dir)
            d.mkdir(parents=True, exist_ok=True)
            (d / f"{time.time_ns()}.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
        choice = (data.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        text = strip_thinking(msg.get("content") or "")
        usage = data.get("usage") or {}
        return LLMResponse(
            text=text,
            input_tokens=int(usage.get("prompt_tokens", 0)),
            output_tokens=int(usage.get("completion_tokens", 0)),
            latency_s=latency,
            model=self.model,
            finish_reason=choice.get("finish_reason"),
        )


def sarvam_provider(model: str = "sarvam-105b", reasoning_effort: str | None = "low") -> OpenAICompatProvider:
    """Sarvam's chat completions API (https://docs.sarvam.ai). Uses the api-subscription-key header.

    sarvam-105b reasons by default ("medium"); reasoning tokens are billed as output and can
    use up max_tokens before any answer is written, so CodeSentry defaults to "low".
    """
    key = os.environ.get("SARVAM_API_KEY")
    if not key:
        raise SystemExit("Set SARVAM_API_KEY to use the Sarvam provider.")
    return OpenAICompatProvider(
        model=model,
        base_url=os.environ.get("SARVAM_BASE_URL", "https://api.sarvam.ai/v1"),
        api_key=key,
        extra_headers={"api-subscription-key": key},
        supports_json_mode=True,  # Sarvam supports response_format json_object
        reasoning_effort=reasoning_effort,
    )


def openai_provider(model: str, reasoning_effort: str | None = None) -> OpenAICompatProvider:
    key = os.environ.get("OPENAI_API_KEY")
    if not key:
        raise SystemExit("Set OPENAI_API_KEY (and optionally OPENAI_BASE_URL) to use the openai provider.")
    return OpenAICompatProvider(
        model=model,
        base_url=os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1"),
        api_key=key,
        supports_json_mode=os.environ.get("OPENAI_JSON_MODE", "1") != "0",
        reasoning_effort=reasoning_effort,
    )
