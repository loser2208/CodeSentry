"""Provider-neutral LLM interface with retries and on-disk caching."""

from __future__ import annotations

import http.client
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
    finish_reason: str | None = None  # "stop", "length", ... when the provider reports it


class TransientError(Exception):
    """Errors worth retrying (rate limits, 5xx, timeouts, dropped connections)."""


class ProviderBlocked(RuntimeError):
    """The provider's gateway refused the request (e.g. a WAF 403 on exploit-looking code). Not retried."""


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
        if e.code == 403 and "<html" in detail.lower():
            # an HTML 403 comes from the gateway, not the API (an API auth error is JSON)
            raise ProviderBlocked(f"HTTP 403 from gateway at {url} (request body rejected)") from e
        raise RuntimeError(f"HTTP {e.code} from {url}: {detail}") from e
    except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException) as e:
        # RemoteDisconnected, IncompleteRead, connection resets: retry
        raise TransientError(f"{type(e).__name__}: {e}") from e


class LLMClient:
    """Wraps a provider with caching and exponential-backoff retries."""

    def __init__(self, provider: Provider, cache: ResponseCache | None = None, max_retries: int = 5) -> None:
        self.provider = provider
        self.cache = cache
        self.max_retries = max_retries

    @property
    def model(self) -> str:
        return self.provider.model

    def _fingerprint(self) -> str:
        fp = getattr(self.provider, "fingerprint", None)
        return fp() if callable(fp) else self.provider.model

    def complete(self, system: str, user: str, *, json_mode: bool = True, max_tokens: int = 2000) -> LLMResponse:
        key = None
        if self.cache is not None:
            key = self.cache.key(self._fingerprint(), system, user, json_mode, max_tokens)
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
        # never cache empty or cut-off replies: a rerun with a bigger budget must call the model again
        if self.cache is not None and key is not None and resp.text.strip() and resp.finish_reason != "length":
            self.cache.put(key, {k: v for k, v in resp.__dict__.items() if k != "cached"})
        return resp
