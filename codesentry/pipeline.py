"""Orchestrates: static candidates -> analyst agent -> verifier agent -> ranked findings."""

from __future__ import annotations

import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from .agents import Analyst, ParseError, Verifier
from .cost import CostLedger
from .llm import LLMClient
from .models import Candidate, FileResult, Finding


class RateLimiter:
    """Simple token bucket: at most `rpm` LLM calls started per minute across threads."""

    def __init__(self, rpm: int | None) -> None:
        self.interval = 60.0 / rpm if rpm else 0.0
        self._next = time.monotonic()
        self._lock = threading.Lock()

    def wait(self) -> None:
        if not self.interval:
            return
        with self._lock:
            now = time.monotonic()
            start = max(now, self._next)
            self._next = start + self.interval
        time.sleep(max(0.0, start - now))


class _LimitedClient(LLMClient):
    def __init__(self, inner: LLMClient, limiter: RateLimiter) -> None:
        super().__init__(inner.provider, inner.cache, inner.max_retries)
        self._limiter = limiter

    def complete(self, *args, **kwargs):
        self._limiter.wait()
        return super().complete(*args, **kwargs)


@dataclass
class PipelineConfig:
    verify: bool = True
    workers: int = 4
    rpm: int | None = None
    min_confidence: float = 0.0  # drop analyst findings below this before verification
    # Optional {file: {categories}}: only verify findings in these categories. The eval uses
    # it to skip verifier calls that cannot change the score (findings outside the case's
    # category); it never tells the model anything about the label.
    verify_only: dict[str, set[str]] | None = None
    # Reasoning models (e.g. sarvam-105b) spend output tokens on thinking, so leave headroom.
    analyst_max_tokens: int = 4000
    verifier_max_tokens: int = 1500


class Pipeline:
    def __init__(self, client: LLMClient, ledger: CostLedger | None = None, config: PipelineConfig | None = None) -> None:
        self.config = config or PipelineConfig()
        self.ledger = ledger or CostLedger()
        limited = _LimitedClient(client, RateLimiter(self.config.rpm))
        self.analyst = Analyst(limited, self.ledger, max_tokens=self.config.analyst_max_tokens)
        self.verifier = Verifier(limited, self.ledger, max_tokens=self.config.verifier_max_tokens)

    def _process(self, cand: Candidate) -> FileResult:
        result = FileResult(file=cand.file, candidate_categories=cand.categories)
        try:
            findings = [f for f in self.analyst.run(cand) if f.confidence >= self.config.min_confidence]
            if self.config.verify:
                wanted = None if self.config.verify_only is None else self.config.verify_only.get(cand.file, set())
                for f in findings:
                    if wanted is not None and f.category not in wanted:
                        continue
                    try:
                        self.verifier.run(cand, f)
                    except ParseError as e:
                        # keep the finding unverified rather than silently dropping it
                        f.verdict_reason = f"verifier output unusable: {e}"
            result.findings = findings
        except Exception as e:  # one bad file must not sink a 1000-file scan
            result.error = f"{type(e).__name__}: {e}"
        return result

    def run(self, candidates: list[Candidate], progress: bool = False) -> list[FileResult]:
        results: list[FileResult] = [None] * len(candidates)  # type: ignore[list-item]
        done = 0
        lock = threading.Lock()

        def work(i: int, c: Candidate) -> None:
            nonlocal done
            results[i] = self._process(c)
            if progress:
                with lock:
                    done += 1
                    step = max(1, len(candidates) // 20)
                    if done % step == 0 or done == len(candidates):
                        end = "" if sys.stdout.isatty() else "\n"
                        print(f"\r  analysed {done}/{len(candidates)} files", end=end, flush=True)

        with ThreadPoolExecutor(max_workers=max(1, self.config.workers)) as pool:
            list(pool.map(lambda a: work(*a), enumerate(candidates)))
        if progress and candidates and sys.stdout.isatty():
            print()
        return results


def ranked_findings(results: list[FileResult], include_rejected: bool = False) -> list[Finding]:
    out = []
    for r in results:
        out.extend(r.findings if include_rejected else r.confirmed())
    return sorted(out, key=lambda f: (-f.risk, f.file, f.line))
