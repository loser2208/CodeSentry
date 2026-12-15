import json

import pytest

from codesentry.agents import Analyst, ParseError, extract_json, parse_findings, parse_verdict
from codesentry.cost import CostLedger
from codesentry.llm import LLMClient, LLMResponse
from codesentry.models import Candidate

CAND = Candidate(file="A.java", language="java", categories=["sqli"], sink_lines=[3], code="a\nb\nc\nd\n")


def test_extract_json_from_fences_and_prose():
    text = 'Sure! Here you go:\n```json\n{"findings": [{"trace": "a } in a string"}]}\n```\nthanks'
    assert extract_json(text)["findings"][0]["trace"] == "a } in a string"


def test_extract_json_errors():
    with pytest.raises(ParseError):
        extract_json("no json here")
    with pytest.raises(ParseError):
        extract_json('{"a": 1')


def test_parse_findings_validates_and_clamps():
    obj = {
        "findings": [
            {"category": "SQLI", "line": 99, "confidence": 7, "severity": "weird"},
            {"category": "not-a-category", "line": 1},
        ]
    }
    fs = parse_findings(obj, CAND)
    assert len(fs) == 1
    f = fs[0]
    assert (f.category, f.cwe, f.line, f.confidence, f.severity) == ("sqli", 89, 4, 1.0, "critical")


def test_parse_verdict():
    assert parse_verdict({"verdict": "Rejected", "confidence": "0.9", "reason": "constant"})[:2] == ("rejected", 0.9)
    with pytest.raises(ParseError):
        parse_verdict({"verdict": "maybe"})


class FlakyProvider:
    """Returns prose first, then valid JSON: exercises the repair path."""

    model = "flaky"

    def __init__(self):
        self.calls = 0

    def _complete(self, system, user, *, json_mode, max_tokens):
        self.calls += 1
        text = "I think there is SQL injection." if self.calls == 1 else json.dumps(
            {"sources": ["name"], "findings": [{"category": "sqli", "line": 3, "confidence": 0.9}]}
        )
        return LLMResponse(text=text, input_tokens=100, output_tokens=10, latency_s=0.1, model=self.model)


def test_analyst_repairs_unparseable_reply():
    provider = FlakyProvider()
    ledger = CostLedger()
    findings = Analyst(LLMClient(provider), ledger).run(CAND)
    assert provider.calls == 2
    assert [f.category for f in findings] == ["sqli"]
    stages = ledger.summary()["stages"]
    assert stages["analyze"]["calls"] == 1 and stages["analyze_repair"]["calls"] == 1
