"""Render scan results as Markdown, JSON and SARIF (for GitHub code scanning)."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from . import __version__
from .models import CATEGORIES, FileResult, Finding
from .pipeline import ranked_findings


def to_json(results: list[FileResult], cost: dict[str, Any], meta: dict[str, Any]) -> dict[str, Any]:
    return {
        "meta": meta,
        "cost": cost,
        "findings": [f.to_dict() for f in ranked_findings(results)],
        "rejected": [f.to_dict() for r in results for f in r.findings if f.verdict == "rejected"],
        "errors": {r.file: r.error for r in results if r.error},
    }


def to_markdown(results: list[FileResult], cost: dict[str, Any], meta: dict[str, Any], top: int = 50) -> str:
    findings = ranked_findings(results)
    rejected = sum(1 for r in results for f in r.findings if f.verdict == "rejected")
    lines = [
        "# CodeSentry report",
        "",
        f"- Target: `{meta.get('target')}` - model: `{meta.get('model')}`",
        f"- Files scanned: {meta.get('files_scanned')} - sent to analyst: {meta.get('candidates')}",
        f"- Findings: **{len(findings)}** kept, {rejected} rejected by the verifier",
    ]
    total = cost.get("total", {})
    usd = total.get("usd")
    lines.append(
        f"- LLM usage: {total.get('calls', 0)} calls, {total.get('input_tokens', 0):,} input + "
        f"{total.get('output_tokens', 0):,} output tokens" + (f", ${usd:.4f}" if usd is not None else "")
    )
    by_sev = Counter(f.severity for f in findings)
    if findings:
        lines += ["", "| Severity | Count |", "|---|---|"]
        lines += [f"| {s} | {by_sev[s]} |" for s in ("critical", "high", "medium", "low") if by_sev[s]]
        lines += ["", "## Ranked findings", "", "| # | Risk | Location | Issue | Fix |", "|---|---|---|---|---|"]
        for i, f in enumerate(findings[:top], 1):
            issue = f"{CATEGORIES[f.category]['name']} (CWE-{f.cwe}): {f.explanation}".replace("|", "\\|").replace("\n", " ")
            fix = f.fix.replace("|", "\\|").replace("\n", " ")
            lines.append(f"| {i} | {f.risk:.2f} | `{f.file}:{f.line}` | {issue} | {fix} |")
    errors = [r for r in results if r.error]
    if errors:
        lines += ["", "## Files that failed", ""] + [f"- `{r.file}`: {r.error}" for r in errors]
    return "\n".join(lines) + "\n"


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def to_sarif(results: list[FileResult]) -> dict[str, Any]:
    findings: list[Finding] = ranked_findings(results)
    rules = sorted({f.category for f in findings})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CodeSentry",
                        "version": __version__,
                        "rules": [
                            {"id": c, "name": CATEGORIES[c]["name"], "properties": {"cwe": f"CWE-{CATEGORIES[c]['cwe']}"}}
                            for c in rules
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f.category,
                        "level": _SARIF_LEVEL.get(f.severity, "warning"),
                        "message": {"text": f"{f.explanation} Fix: {f.fix}"},
                        "locations": [
                            {"physicalLocation": {"artifactLocation": {"uri": f.file}, "region": {"startLine": f.line}}}
                        ],
                        "properties": {"risk": round(f.risk, 3), "verdict": f.verdict},
                    }
                    for f in findings
                ],
            }
        ],
    }


def dump(obj: Any, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        if isinstance(obj, str):
            fh.write(obj)
        else:
            json.dump(obj, fh, indent=2)
