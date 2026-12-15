"""Provider-neutral LLM interface with retries and on-disk caching."""

from __future__ import annotations

import json
import random
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Protocol

from .cache import ResponseCache


@dataclass
class LLMResponse:
    text: str
    input_tokens: int
    output_tokens: int
    latency_s: float
    model: str
    cached: bool = False


class TransientError(Exception):
    """Errors worth retrying (rate limits, 5xx, timeouts)."""


class Provider(Protocol):
    model: str

    def _complete(self, system: str, user: str, *, json_mode: bool, max_tokens: int) -> LLMResponse: ...


def post_json(url: str, headers: dict[str, str], body: dict[str, Any], timeout: float) -> dict[str, Any]:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", **headers}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")[:500]
        if e.code in (408, 409, 429) or e.code >= 500:
            raise TransientError(f"HTTP {e.code}: {detail}") from e
        raise RuntimeError(f"HTTP {e.code} from {url}: {detail}") from e
    except (urllib.error.URLError, TimeoutError) as e:
        raise TransientError(str(e)) from e


class LLMClient:
    """Wraps a provider with caching and exponential-backoff retries."""

    def __init__(self, provider: Provider, cache: ResponseCache | None = None, max_retries: int = 5) -> None:
        self.provider = provider
        self.cache = cache
        self.max_retries = max_retries

    @property
    def model(self) -> str:
        return self.provider.model

    def complete(self, system: str, user: str, *, json_mode: bool = True, max_tokens: int = 2000) -> LLMResponse:
        key = None
        if self.cache is not None:
            key = self.cache.key(self.provider.model, system, user, json_mode, max_tokens)
            hit = self.cache.get(key)
            if hit is not None:
                return LLMResponse(**{**hit, "cached": True})
        delay = 1.0
        for attempt in range(self.max_retries + 1):
            try:
                resp = self.provider._complete(system, user, json_mode=json_mode, max_tokens=max_tokens)
                break
            except TransientError:
                if attempt == self.max_retries:
                    raise
                time.sleep(delay + random.uniform(0, delay / 2))
                delay = min(delay * 2, 30.0)
        if self.cache is not None and key is not None:
            self.cache.put(key, {k: v for k, v in resp.__dict__.items() if k != "cached"})
        return resp
