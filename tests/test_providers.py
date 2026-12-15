"""Provider adapters against a local fake HTTP server (no network, no keys)."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from codesentry.llm.anthropic import AnthropicProvider
from codesentry.llm.base import LLMClient, TransientError
from codesentry.llm.openai_compat import OpenAICompatProvider


class _Handler(BaseHTTPRequestHandler):
    seen: list = []
    fail_first: int = 0

    def log_message(self, *args):  # keep test output quiet
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        _Handler.seen.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body))
        if _Handler.fail_first > 0:
            _Handler.fail_first -= 1
            self.send_response(429)
            self.end_headers()
            self.wfile.write(b'{"error": "slow down"}')
            return
        if self.path.endswith("/chat/completions"):
            payload = {
                "choices": [{"message": {"content": '<think>hmm</think>{"verdict": "confirmed"}'}}],
                "usage": {"prompt_tokens": 11, "completion_tokens": 3},
            }
        else:
            payload = {"content": [{"type": "text", "text": '{"ok": true}'}], "usage": {"input_tokens": 7, "output_tokens": 2}}
        data = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def server():
    _Handler.seen = []
    _Handler.fail_first = 0
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_openai_compat_sends_sarvam_header_and_strips_thinking(server):
    p = OpenAICompatProvider("sarvam-105b", f"{server}/v1", "sk_test", extra_headers={"api-subscription-key": "sk_test"}, supports_json_mode=False)
    r = p._complete("sys", "user", json_mode=True, max_tokens=50)
    assert r.text == '{"verdict": "confirmed"}'
    assert (r.input_tokens, r.output_tokens) == (11, 3)
    path, headers, body = _Handler.seen[0]
    assert path == "/v1/chat/completions"
    assert headers["api-subscription-key"] == "sk_test"
    assert "response_format" not in body and body["messages"][0]["role"] == "system"


def test_client_retries_rate_limits(server, monkeypatch):
    monkeypatch.setattr("codesentry.llm.base.time.sleep", lambda s: None)
    _Handler.fail_first = 2
    p = OpenAICompatProvider("m", f"{server}/v1", "k")
    r = LLMClient(p, max_retries=3).complete("s", "u")
    assert r.output_tokens == 3 and len(_Handler.seen) == 3


def test_client_gives_up_after_max_retries(server, monkeypatch):
    monkeypatch.setattr("codesentry.llm.base.time.sleep", lambda s: None)
    _Handler.fail_first = 10
    with pytest.raises(TransientError):
        LLMClient(OpenAICompatProvider("m", f"{server}/v1", "k"), max_retries=1).complete("s", "u")


def test_anthropic_adapter(server, monkeypatch):
    import codesentry.llm.anthropic as mod

    real_post = mod.post_json
    monkeypatch.setattr(mod, "post_json", lambda url, h, b, t: real_post(f"{server}/v1/messages", h, b, t))
    r = AnthropicProvider("claude-x", "key")._complete("sys", "user", json_mode=True, max_tokens=10)
    assert r.text == '{"ok": true}' and r.input_tokens == 7
    path, headers, body = _Handler.seen[0]
    assert headers["x-api-key"] == "key" and body["system"] == "sys"
