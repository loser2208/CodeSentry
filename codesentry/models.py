"""Core data types shared by the pipeline, the agents and the benchmark."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

# Vulnerability categories. Names follow the OWASP Benchmark so results can be
# scored directly against its expected-results file.
CATEGORIES: dict[str, dict[str, Any]] = {
    "sqli": {"cwe": 89, "name": "SQL injection", "severity": "critical"},
    "cmdi": {"cwe": 78, "name": "OS command injection", "severity": "critical"},
    "pathtraver": {"cwe": 22, "name": "Path traversal", "severity": "high"},
    "xss": {"cwe": 79, "name": "Cross-site scripting", "severity": "high"},
    "ldapi": {"cwe": 90, "name": "LDAP injection", "severity": "high"},
    "xpathi": {"cwe": 643, "name": "XPath injection", "severity": "high"},
    "trustbound": {"cwe": 501, "name": "Trust boundary violation", "severity": "medium"},
    "crypto": {"cwe": 327, "name": "Weak encryption algorithm", "severity": "medium"},
    "hash": {"cwe": 328, "name": "Weak hash algorithm", "severity": "medium"},
    "weakrand": {"cwe": 330, "name": "Weak randomness", "severity": "medium"},
    "securecookie": {"cwe": 614, "name": "Cookie without Secure flag", "severity": "low"},
    # Python-only categories used by the generic scanner (not in OWASP Benchmark)
    "codeinj": {"cwe": 94, "name": "Code injection (eval/exec)", "severity": "critical"},
    "deserialization": {"cwe": 502, "name": "Unsafe deserialization", "severity": "critical"},
    "tlsverify": {"cwe": 295, "name": "TLS certificate verification disabled", "severity": "high"},
}

# Findings about weak primitives do not need attacker-controlled input to be real.
WEAK_PRIMITIVE_CATEGORIES = {"crypto", "hash", "weakrand", "securecookie", "tlsverify"}

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_WEIGHT = {"critical": 4.0, "high": 3.0, "medium": 2.0, "low": 1.0}


@dataclass
class Candidate:
    """A file region that the static pass thinks is worth sending to the analyst."""

    file: str  # path relative to the scan root
    language: str  # "java" | "python"
    categories: list[str]  # categories whose sink patterns matched
    sink_lines: list[int]  # 1-based line numbers of matched sinks
    code: str  # full file text (files are kept whole; see ingest.py)
    sinks: dict[str, list[int]] = field(default_factory=dict)  # category -> sink lines
    config: dict[str, str] = field(default_factory=dict)  # project config values this file references

    def numbered_code(self) -> str:
        return "\n".join(f"{i:4d}| {line}" for i, line in enumerate(self.code.splitlines(), start=1))


@dataclass
class Finding:
    file: str
    category: str
    cwe: int
    line: int
    severity: str
    confidence: float
    source: str
    sink: str
    trace: str
    explanation: str
    fix: str
    # filled in by the verifier
    verdict: str | None = None  # "confirmed" | "rejected" | None (not verified)
    verdict_reason: str | None = None
    verdict_confidence: float | None = None

    @property
    def risk(self) -> float:
        conf = self.verdict_confidence if self.verdict_confidence is not None else self.confidence
        return SEVERITY_WEIGHT.get(self.severity, 1.0) * max(0.0, min(1.0, conf))

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["risk"] = round(self.risk, 3)
        return d


@dataclass
class FileResult:
    file: str
    candidate_categories: list[str]
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None

    def confirmed(self) -> list[Finding]:
        return [f for f in self.findings if f.verdict != "rejected"]
