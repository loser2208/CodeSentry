"""Prompts for the analyst and verifier agents."""

from __future__ import annotations

import json

from .models import CATEGORIES, WEAK_PRIMITIVE_CATEGORIES, Candidate, Finding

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

_VERIFIER_JSON = """Return ONLY a JSON object:
{"verdict": "confirmed"|"rejected", "confidence": number between 0 and 1, "reason": string}"""

_JUDGE_THE_CODE = """Judge whether the vulnerability exists in the code, not whether the analyst described it well.
If the analyst's trace or line numbers are wrong but the vulnerability is real, confirm it.
Reject only when you can point to the specific code that makes it safe."""

# v2: after the first live run, 35 of 52 true positives were rejected. Two patterns:
# weak-primitive findings were rejected because "the input is not attacker-controlled",
# and real bugs were rejected because the analyst's trace was worded wrongly.
VERIFIER_SYSTEM_TAINT = (
    """You are a sceptical security reviewer. Another analyst reported the injection-style finding below.
Your job is to reject false positives.

Check, in order:
1. Is the claimed source really attacker-controlled (parameters, headers, cookies, query string, body)?
2. Follow the value to the sink. Is it overwritten, replaced by a constant, swapped for a different
   collection element, or sanitised/encoded for this sink type before use?
3. Are all branches on the path reachable? Evaluate constant arithmetic carefully (Java integer
   division truncates) and string comparisons.

"""
    + _JUDGE_THE_CODE
    + "\n\n"
    + _VERIFIER_JSON
)

VERIFIER_SYSTEM_PRIMITIVE = (
    """You are a sceptical security reviewer. Another analyst reported a weak-security-primitive finding.
Such findings do NOT need attacker-controlled input: never reject one because the input is not
attacker-controlled.

Check:
1. Which algorithm, class or flag is actually used at runtime on a reachable path? Resolve string
   constants, variables and the CONFIG values given with the code.
2. Weak (confirm): hashes MD5, MD2, MD4, SHA-1 ("SHA1", "SHA-1", "SHA"); ciphers DES, DESede/3DES,
   RC2, RC4, any ECB mode; java.util.Random, Math.random, ThreadLocalRandom or Python random used for
   values such as cookies, tokens, session data or IDs; a cookie created without setSecure(true);
   TLS certificate verification disabled.
3. Strong (reject): SHA-256/384/512, SHA-3, AES-GCM/CCM, SecureRandom or secrets, setSecure(true).

"""
    + _JUDGE_THE_CODE
    + "\n\n"
    + _VERIFIER_JSON
)

# kept for backward compatibility with code that imports it
VERIFIER_SYSTEM = VERIFIER_SYSTEM_TAINT

REPAIR_SUFFIX = """

Your previous reply could not be used: {error}
Reply again with ONLY the JSON object in the required shape."""


def allowed_categories(language: str) -> list[str]:
    java_only = ["sqli", "cmdi", "pathtraver", "xss", "ldapi", "xpathi", "trustbound", "crypto", "hash", "weakrand", "securecookie"]
    python = ["sqli", "cmdi", "pathtraver", "xss", "codeinj", "deserialization", "hash", "weakrand", "tlsverify", "crypto"]
    return java_only if language == "java" else python


def _config_block(c: Candidate) -> str:
    if not c.config:
        return ""
    lines = "\n".join(f"{k} = {v}" for k, v in c.config.items())
    return f"CONFIG (project configuration values this file reads):\n{lines}\n"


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
        f"{_config_block(c)}"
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
        f"{_config_block(c)}"
        "<code>\n"
        f"{c.numbered_code()}\n"
        "</code>"
    )
    system = VERIFIER_SYSTEM_PRIMITIVE if f.category in WEAK_PRIMITIVE_CATEGORIES else VERIFIER_SYSTEM_TAINT
    return system, user
