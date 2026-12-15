"""Token and cost accounting per pipeline stage."""

from __future__ import annotations

import threading
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from .llm import LLMResponse


def percentile(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = (len(s) - 1) * q
    lo, hi = int(idx), min(int(idx) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (idx - lo)


@dataclass
class StageStats:
    calls: int = 0
    cached: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    latencies: list[float] = field(default_factory=list)


class CostLedger:
    """Thread-safe ledger. Prices are USD per 1M tokens; leave them None to report tokens only."""

    def __init__(self, price_in: float | None = None, price_out: float | None = None) -> None:
        self.price_in = price_in
        self.price_out = price_out
        self._stages: dict[str, StageStats] = defaultdict(StageStats)
        self._lock = threading.Lock()

    def record(self, stage: str, resp: LLMResponse) -> None:
        with self._lock:
            s = self._stages[stage]
            s.calls += 1
            if resp.cached:
                s.cached += 1
                return  # cached calls cost nothing
            s.input_tokens += resp.input_tokens
            s.output_tokens += resp.output_tokens
            s.latencies.append(resp.latency_s)

    def _usd(self, tin: int, tout: int) -> float | None:
        if self.price_in is None or self.price_out is None:
            return None
        return round(tin / 1e6 * self.price_in + tout / 1e6 * self.price_out, 6)

    def summary(self, n_files: int | None = None) -> dict[str, Any]:
        stages = {}
        tot_in = tot_out = tot_calls = 0
        for name, s in sorted(self._stages.items()):
            stages[name] = {
                "calls": s.calls,
                "cached_calls": s.cached,
                "input_tokens": s.input_tokens,
                "output_tokens": s.output_tokens,
                "usd": self._usd(s.input_tokens, s.output_tokens),
                "latency_p50_s": round(percentile(s.latencies, 0.5), 3),
                "latency_p95_s": round(percentile(s.latencies, 0.95), 3),
            }
            tot_in += s.input_tokens
            tot_out += s.output_tokens
            tot_calls += s.calls
        total_usd = self._usd(tot_in, tot_out)
        out: dict[str, Any] = {
            "stages": stages,
            "total": {"calls": tot_calls, "input_tokens": tot_in, "output_tokens": tot_out, "usd": total_usd},
        }
        if n_files:
            out["per_file"] = {
                "tokens": round((tot_in + tot_out) / n_files, 1),
                "usd": None if total_usd is None else round(total_usd / n_files, 6),
            }
        return out
