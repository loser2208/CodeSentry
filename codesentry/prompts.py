"""Prompts for the analyst and verifier agents."""

from __future__ import annotations

import json

from .models import CATEGORIES, Candidate, Finding

ANALYST_SYSTEM = """You are a senior application-security engineer reviewing source code for exploitable vulnerabilities.

Work in three steps and record each step in the JSON you return:
1. SOURCES: list every place untrusted data enters (HTTP parameters, headers, cookies, query strings, request bodies, files, environment).
2. TRACE: for each source, follow the data through assignments, helpers, collections, string building, branches and encoders until it reaches a sensitive sink, or until it is overwritten, sanitised or never used.
3. REPORT: report a finding only when untrusted data really reaches the sink unsanitised on a reachable path, or when the code itself uses a weak primitive (weak hash, weak cipher, weak random for security values, cookie without Secure flag).

Rules:
- Evaluate constant conditions. If a branch can never run, data on it does not reach the sink.
- A value that is replaced with a constant, or taken from a different safe element of a collection, is no longer tainted.
- Parameterised queries with bound parameters are safe; string-concatenated queries are not.
- Use only these categories: {categories}.
- Return ONLY a JSON object, no prose, in exactly this shape:
{{"sources": [string], "findings": [{{"category": string, "line": int, "severity": "critical"|"high"|"medium"|"low", "confidence": number between 0 and 1, "source": string, "sink": string, "trace": string, "explanation": string, "fix": string}}]}}
- If there is no real vulnerability, return {{"sources": [...], "findings": []}}."""

VERIFIER_SYSTEM = """You are a sceptical security reviewer. Another analyst reported the finding below. Your job is to reject false positives.

Check, in order:
1. Is the claimed source really attacker-controlled?
2. Follow the exact path to the sink. Is the tainted value overwritten, replaced by a constant, swapped for a different collection element, or sanitised/encoded for this sink type before use?
3. Are all branches on the path reachable? Evaluate constant arithmetic and string comparisons.
4. For weak-crypto, weak-hash, weak-random and cookie findings: is the algorithm or flag really weak/missing at runtime (check the actual algorithm string and the actual class used)?

Confirm only if the vulnerability is real on a reachable path. Return ONLY a JSON object:
{"verdict": "confirmed"|"rejected", "confidence": number between 0 and 1, "reason": string}"""

REPAIR_SUFFIX = """

Your previous reply could not be used: {error}
Reply again with ONLY the JSON object in the required shape."""


def allowed_categories(language: str) -> list[str]:
    java_only = ["sqli", "cmdi", "pathtraver", "xss", "ldapi", "xpathi", "trustbound", "crypto", "hash", "weakrand", "securecookie"]
    python = ["sqli", "cmdi", "pathtraver", "xss", "codeinj", "deserialization", "hash", "weakrand", "tlsverify", "crypto"]
    return java_only if language == "java" else python


def analyst_messages(c: Candidate) -> tuple[str, str]:
    cats = allowed_categories(c.language)
    legend = "; ".join(f"{k} = {CATEGORIES[k]['name']} (CWE-{CATEGORIES[k]['cwe']})" for k in cats)
    system = ANALYST_SYSTEM.format(categories=legend)
    user = (
        "### TASK: ANALYZE\n"
        f"File: {c.file}\n"
        f"Language: {c.language}\n"
        f"Candidate categories: {', '.join(c.categories)}\n"
        f"Sink lines: {', '.join(map(str, c.sink_lines))}\n"
        f"Pattern hits: {'; '.join(f'{k}@' + ','.join(map(str, v)) for k, v in sorted(c.sinks.items()))}\n"
        "The candidate categories come from a pattern matcher and are hints, not conclusions.\n"
        "<code>\n"
        f"{c.numbered_code()}\n"
        "</code>"
    )
    return system, user


def verifier_messages(c: Candidate, f: Finding) -> tuple[str, str]:
    finding = {
        "category": f.category,
        "line": f.line,
        "source": f.source,
        "sink": f.sink,
        "trace": f.trace,
        "explanation": f.explanation,
    }
    user = (
        "### TASK: VERIFY\n"
        f"File: {c.file}\n"
        f"FINDING: {json.dumps(finding)}\n"
        "<code>\n"
        f"{c.numbered_code()}\n"
        "</code>"
    )
    return VERIFIER_SYSTEM, user
