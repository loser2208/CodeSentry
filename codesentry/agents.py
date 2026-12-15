"""Analyst and verifier agents: prompt, call, parse, validate, repair."""

from __future__ import annotations

import json
import re
from typing import Any

from .cost import CostLedger
from .llm import LLMClient
from .models import CATEGORIES, SEVERITIES, Candidate, Finding
from .prompts import REPAIR_SUFFIX, allowed_categories, analyst_messages, verifier_messages


class ParseError(ValueError):
    pass


class TruncatedOutput(ParseError):
    """The model hit max_tokens before finishing its answer (often: reasoning used the budget)."""


def extract_json(text: str) -> dict[str, Any]:
    """Pull the first JSON object out of a model reply (handles code fences and stray prose)."""
    t = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", t, re.S)
    if fence:
        t = fence.group(1)
    start = t.find("{")
    if start < 0:
        raise ParseError("no JSON object found")
    depth = 0
    in_str = False
    esc = False
    for i in range(start, len(t)):
        ch = t[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                try:
                    obj = json.loads(t[start : i + 1])
                except json.JSONDecodeError as e:
                    raise ParseError(f"invalid JSON: {e}") from e
                if not isinstance(obj, dict):
                    raise ParseError("top-level JSON is not an object")
                return obj
    raise ParseError("unterminated JSON object")


def _clamp01(x: Any, default: float) -> float:
    try:
        return max(0.0, min(1.0, float(x)))
    except (TypeError, ValueError):
        return default


def parse_findings(obj: dict[str, Any], cand: Candidate) -> list[Finding]:
    raw = obj.get("findings")
    if not isinstance(raw, list):
        raise ParseError("'findings' must be a list")
    allowed = set(allowed_categories(cand.language))
    n_lines = max(1, len(cand.code.splitlines()))
    out: list[Finding] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ParseError("each finding must be an object")
        cat = str(item.get("category", "")).strip().lower()
        if cat not in allowed:
            continue  # ignore off-schema categories rather than fail the whole file
        try:
            line = int(item.get("line", 0))
        except (TypeError, ValueError):
            line = 0
        line = min(max(line, 1), n_lines)
        sev = str(item.get("severity", "")).lower()
        if sev not in SEVERITIES:
            sev = CATEGORIES[cat]["severity"]
        out.append(
            Finding(
                file=cand.file,
                category=cat,
                cwe=int(CATEGORIES[cat]["cwe"]),
                line=line,
                severity=sev,
                confidence=_clamp01(item.get("confidence"), 0.5),
                source=str(item.get("source", ""))[:300],
                sink=str(item.get("sink", ""))[:300],
                trace=str(item.get("trace", ""))[:1000],
                explanation=str(item.get("explanation", ""))[:1000],
                fix=str(item.get("fix", ""))[:1000],
            )
        )
    return out


def parse_verdict(obj: dict[str, Any]) -> tuple[str, float, str]:
    verdict = str(obj.get("verdict", "")).lower().strip()
    if verdict not in ("confirmed", "rejected"):
        raise ParseError("'verdict' must be 'confirmed' or 'rejected'")
    return verdict, _clamp01(obj.get("confidence"), 0.5), str(obj.get("reason", ""))[:1000]


def _call_with_repair(client: LLMClient, ledger: CostLedger, stage: str, system: str, user: str, parse, max_tokens: int):
    resp = client.complete(system, user, json_mode=True, max_tokens=max_tokens)
    ledger.record(stage, resp)
    try:
        return parse(extract_json(resp.text))
    except ParseError as e:
        if resp.finish_reason == "length":
            # asking again with the same budget would be cut off the same way
            raise TruncatedOutput(
                f"reply cut off at max_tokens={max_tokens} ({resp.output_tokens} output tokens); "
                "raise --max-tokens or lower --reasoning-effort"
            ) from e
        resp2 = client.complete(system, user + REPAIR_SUFFIX.format(error=e), json_mode=True, max_tokens=max_tokens)
        ledger.record(f"{stage}_repair", resp2)
        try:
            return parse(extract_json(resp2.text))
        except ParseError as e2:
            if resp2.finish_reason == "length":
                raise TruncatedOutput(f"repair reply cut off at max_tokens={max_tokens}") from e2
            raise


class Analyst:
    def __init__(self, client: LLMClient, ledger: CostLedger, max_tokens: int = 2500) -> None:
        self.client, self.ledger, self.max_tokens = client, ledger, max_tokens

    def run(self, cand: Candidate) -> list[Finding]:
        system, user = analyst_messages(cand)
        findings = _call_with_repair(
            self.client, self.ledger, "analyze", system, user, lambda o: parse_findings(o, cand), self.max_tokens
        )
        # one finding per (category, line): models sometimes repeat themselves
        seen: set[tuple[str, int]] = set()
        unique = []
        for f in findings:
            if (f.category, f.line) not in seen:
                seen.add((f.category, f.line))
                unique.append(f)
        return unique


class Verifier:
    def __init__(self, client: LLMClient, ledger: CostLedger, max_tokens: int = 800) -> None:
        self.client, self.ledger, self.max_tokens = client, ledger, max_tokens

    def run(self, cand: Candidate, finding: Finding) -> Finding:
        system, user = verifier_messages(cand, finding)
        verdict, conf, reason = _call_with_repair(
            self.client, self.ledger, "verify", system, user, parse_verdict, self.max_tokens
        )
        finding.verdict, finding.verdict_confidence, finding.verdict_reason = verdict, conf, reason
        return finding
