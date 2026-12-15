"""Deterministic, rule-based stand-in for an LLM.

Used by the test suite and CI so the whole pipeline (prompting, parsing,
verification, ranking, cost accounting, eval, regression gate) runs offline.
It is NOT a model and its accuracy numbers mean nothing.
"""

from __future__ import annotations

import json
import re

from ..models import CATEGORIES
from .base import LLMResponse

_SAFE_MARKERS = (
    "This_should_always_happen",
    'bar = "safe!"',
    "encodeForHTML",
    "encodeForSQL",
    "htmlEscape",
    "shlex.quote",
    "SafeLoader",
)


class MockProvider:
    model = "mock-rules-v1"

    def _complete(self, system: str, user: str, *, json_mode: bool, max_tokens: int) -> LLMResponse:
        if "### TASK: VERIFY" in user:
            out = self._verify(user)
        else:
            out = self._analyze(user)
        text = json.dumps(out)
        return LLMResponse(
            text=text,
            input_tokens=(len(system) + len(user)) // 4,
            output_tokens=len(text) // 4,
            latency_s=0.0,
            model=self.model,
        )

    @staticmethod
    def _code(user: str) -> str:
        m = re.search(r"<code>\n(.*?)\n</code>", user, re.S)
        return m.group(1) if m else ""

    def _analyze(self, user: str) -> dict:
        m = re.search(r"Candidate categories: ([\w, ]+)", user)
        cats = [c.strip() for c in m.group(1).split(",")] if m else []
        hits = dict(re.findall(r"(\w+)@(\d+)", (re.search(r"Pattern hits: ([^\n]*)", user) or [None, ""])[1]))
        findings = []
        for c in cats:
            if c not in CATEGORIES:
                continue
            line = int(hits.get(c, 1))
            findings.append(
                {
                    "category": c,
                    "line": line,
                    "severity": CATEGORIES[c]["severity"],
                    "confidence": 0.6,
                    "source": "request input",
                    "sink": f"{c} sink",
                    "trace": "mock: sink pattern present",
                    "explanation": f"Possible {CATEGORIES[c]['name']}.",
                    "fix": "Validate and encode untrusted input; use safe APIs.",
                }
            )
        return {"sources": ["request input"], "findings": findings}

    def _verify(self, user: str) -> dict:
        code = self._code(user)
        m = re.search(r'"category":\s*"(\w+)"', user)
        cat = m.group(1) if m else ""
        reject = False
        if cat == "weakrand":
            reject = "SecureRandom" in code and "new java.util.Random" not in code and "Math.random" not in code
        elif cat == "hash":
            reject = bool(re.search(r"SHA-(256|384|512)", code))
        elif cat == "crypto":
            reject = "AES/GCM" in code or "OAEP" in code
        elif cat == "securecookie":
            reject = "setSecure(true)" in code
        else:
            reject = any(s in code for s in _SAFE_MARKERS)
        return {
            "verdict": "rejected" if reject else "confirmed",
            "confidence": 0.7,
            "reason": "mock rule: safe pattern found" if reject else "mock rule: no mitigation found",
        }
