"""Regression tests for failure modes seen on the first live sarvam-105b run:
reasoning eating the whole max_tokens budget, unterminated <think> blocks,
gateway 403s on exploit-looking code, and dropped connections."""

import http.client
import json
import urllib.request

import pytest

from codesentry.agents import Analyst, TruncatedOutput
from codesentry.cost import CostLedger
from codesentry.llm import LLMClient, LLMResponse
from codesentry.llm.base import ProviderBlocked, TransientError, post_json
from codesentry.llm.cache import ResponseCache
from codesentry.llm.openai_compat import OpenAICompatProvider, strip_thinking
from codesentry.models import Candidate

CAND = Candidate(file="A.java", language="java", categories=["sqli"], sink_lines=[2], code="a\nb\nc\n")


def test_strip_thinking_handles_cut_off_think_block():
    assert strip_thinking('<think>a</think>{"x": 1}') == '{"x": 1}'
    assert strip_thinking("<think>still reasoning when the budget ran out") == ""


class TruncatingProvider:
    model = "trunc"

    def __init__(self):
        self.calls = 0

    def _complete(self, system, user, *, json_mode, max_tokens):
        self.calls += 1
        return LLMResponse("", 10, max_tokens, 0.1, self.model, finish_reason="length")


def test_truncated_reply_is_not_repaired_or_cached(tmp_path):
    p = TruncatingProvider()
    client = LLMClient(p, cache=ResponseCache(tmp_path / "c.sqlite"))
    with pytest.raises(TruncatedOutput):
        Analyst(client, CostLedger(), max_tokens=100).run(CAND)
    assert p.calls == 1  # no pointless repair call with the same budget
    with pytest.raises(TruncatedOutput):
        Analyst(client, CostLedger(), max_tokens=100).run(CAND)
    assert p.calls == 2  # not served from cache


class FP:
    model = "m"

    def __init__(self, fp):
        self._fp = fp
        self.calls = 0

    def fingerprint(self):
        return self._fp

    def _complete(self, system, user, *, json_mode, max_tokens):
        self.calls += 1
        return LLMResponse('{"findings": []}', 1, 1, 0.0, self.model, finish_reason="stop")


def test_cache_key_includes_provider_settings(tmp_path):
    cache = ResponseCache(tmp_path / "c.sqlite")
    a, b = FP("m|re=medium"), FP("m|re=low")
    LLMClient(a, cache=cache).complete("s", "u")
    LLMClient(a, cache=cache).complete("s", "u")
    LLMClient(b, cache=cache).complete("s", "u")
    assert (a.calls, b.calls) == (1, 1)


def test_reasoning_effort_in_request_body(monkeypatch):
    sent = []

    def fake_post(url, headers, body, timeout):
        sent.append(body)
        return {"choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}], "usage": {}}

    monkeypatch.setattr("codesentry.llm.openai_compat.post_json", fake_post)
    OpenAICompatProvider("m", "http://x/v1", "k", reasoning_effort="off")._complete("s", "u", json_mode=True, max_tokens=5)
    OpenAICompatProvider("m", "http://x/v1", "k", reasoning_effort="low")._complete("s", "u", json_mode=True, max_tokens=5)
    OpenAICompatProvider("m", "http://x/v1", "k")._complete("s", "u", json_mode=True, max_tokens=5)
    assert "reasoning_effort" in sent[0] and sent[0]["reasoning_effort"] is None  # null disables thinking
    assert sent[1]["reasoning_effort"] == "low"
    assert "reasoning_effort" not in sent[2]
    assert sent[0]["response_format"] == {"type": "json_object"}


def test_dropped_connection_is_transient(monkeypatch):
    def boom(*a, **k):
        raise http.client.RemoteDisconnected("Remote end closed connection without response")

    monkeypatch.setattr(urllib.request, "urlopen", boom)
    with pytest.raises(TransientError):
        post_json("http://x", {}, {}, 1)


def test_html_403_is_provider_blocked_and_not_retried(monkeypatch):
    import io
    import urllib.error

    calls = []

    def forbidden(*a, **k):
        calls.append(1)
        raise urllib.error.HTTPError("http://x", 403, "Forbidden", {}, io.BytesIO(b"<html><h1>403 Forbidden</h1></html>"))

    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    p = OpenAICompatProvider("m", "http://x/v1", "k")
    with pytest.raises(ProviderBlocked):
        LLMClient(p, max_retries=3).complete("s", "u")
    assert len(calls) == 1


def test_eval_reports_errors_and_answered_only(tmp_path):
    from codesentry.bench.runner import eval_markdown, run_eval
    from test_eval import _tiny_bench

    bench = _tiny_bench(tmp_path / "bench")

    class HalfBroken:
        model = "half"

        def _complete(self, system, user, *, json_mode, max_tokens):
            if "MD5" in user:  # pretend the gateway blocks this one
                raise ProviderBlocked("HTTP 403 from gateway")
            cat = "weakrand" if "Random" in user else "hash"
            text = json.dumps({"findings": [{"category": cat, "line": 3, "confidence": 0.9}]}) if "### TASK: ANALYZE" in user \
                else json.dumps({"verdict": "confirmed", "confidence": 0.9, "reason": "x"})
            return LLMResponse(text, 10, 10, 0.0, self.model, finish_reason="stop")

    res = run_eval(str(bench), LLMClient(HalfBroken()), sample=None, ci_iters=20, progress=False)
    assert res["meta"]["errors"] == 1 and res["meta"]["error_types"] == {"ProviderBlocked": 1}
    assert res["modes"]["verified_answered_only"]["cases"] == 3
    assert "Errors: 1 of 4" in eval_markdown(res)


def test_config_values_reach_both_agents(tmp_path):
    from codesentry.ingest import collect_candidates
    from codesentry.models import Finding
    from codesentry.prompts import VERIFIER_SYSTEM_PRIMITIVE, VERIFIER_SYSTEM_TAINT, analyst_messages, verifier_messages

    (tmp_path / "res").mkdir()
    (tmp_path / "res" / "app.properties").write_text("# algorithms\nhashAlg1=MD5\nunused=x\n")
    (tmp_path / "H.java").write_text(
        'class H { void f(java.util.Properties p) throws Exception {\n'
        '  String a = p.getProperty("hashAlg1", "SHA512");\n'
        '  java.security.MessageDigest.getInstance(a);\n} }\n'
    )
    [cand], _ = collect_candidates(tmp_path)
    assert cand.config == {"hashAlg1": "MD5"}
    assert "hashAlg1 = MD5" in analyst_messages(cand)[1]

    def finding(cat):
        return Finding("H.java", cat, 328, 3, "medium", 0.8, "", "", "", "", "")

    sys_h, user_h = verifier_messages(cand, finding("hash"))
    assert sys_h is VERIFIER_SYSTEM_PRIMITIVE and "hashAlg1 = MD5" in user_h
    assert verifier_messages(cand, finding("sqli"))[0] is VERIFIER_SYSTEM_TAINT
