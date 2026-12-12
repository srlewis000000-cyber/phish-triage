from types import SimpleNamespace

from conftest import SAMPLES

from phish_triage import ai_summary
from phish_triage.analyzer import analyze_file


class FakeMessages:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return self.response


def fake_client(text="Summary sentence.", stop_reason="end_turn", error=None):
    response = SimpleNamespace(
        stop_reason=stop_reason,
        content=[SimpleNamespace(type="text", text=text)],
    )
    messages = FakeMessages(response, error)
    return SimpleNamespace(beta=SimpleNamespace(messages=messages)), messages


def indicators():
    return analyze_file(SAMPLES / "phish_credential_lure.eml").indicators()


def test_skips_cleanly_without_api_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert ai_summary.summarize(indicators()) == "Skipped: ANTHROPIC_API_KEY is not set."


def test_sends_only_indicators_not_the_email():
    client, messages = fake_client()
    result = ai_summary.summarize(indicators(), client=client)
    assert result == "Summary sentence."

    call = messages.calls[0]
    assert call["model"] == "claude-sonnet-5-5"
    sent = call["messages"][0]["content"]
    # Body text and full addresses stay local; defanged indicators go out.
    assert "online banking profile" not in sent
    assert "alex.morgan@example.org" not in sent
    assert "hxxp://examp1e-bank[.]com" in sent


def test_refusal_becomes_a_note():
    client, _ = fake_client(text="", stop_reason="refusal")
    assert "declined" in ai_summary.summarize(indicators(), client=client)


def test_api_error_becomes_a_note_not_a_crash():
    client, _ = fake_client(error=TimeoutError("slow"))
    result = ai_summary.summarize(indicators(), client=client)
    assert result.startswith("Skipped: Claude API call failed")


def test_real_sdk_builds_the_request_offline():
    """Run the pinned anthropic SDK against a fake transport (no network)."""
    import json

    import anthropic
    import httpx2

    seen = {}

    def handler(request):
        seen["beta"] = request.headers.get("anthropic-beta")
        seen["body"] = json.loads(request.content)
        return httpx2.Response(200, json={
            "id": "msg_test", "type": "message", "role": "assistant", "model": "claude-sonnet-5-5",
            "content": [{"type": "text", "text": "Offline summary."}],
            "stop_reason": "end_turn", "stop_sequence": None,
            "usage": {"input_tokens": 1, "output_tokens": 1},
        })

    client = anthropic.Anthropic(
        api_key="test-key",
        http_client=anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(handler)),
    )
    assert ai_summary.summarize(indicators(), client=client) == "Offline summary."
    assert seen["body"]["model"] == "claude-sonnet-5-5"
    assert seen["body"]["fallbacks"] == "default"
    assert seen["beta"] == "server-side-fallback-2026-07-01"


def test_bad_api_key_is_reported_plainly():
    import anthropic
    import httpx2

    def handler(request):
        return httpx2.Response(401, json={
            "type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"},
        })

    client = anthropic.Anthropic(
        api_key="wrong-key",
        http_client=anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(handler)),
    )
    result = ai_summary.summarize(indicators(), client=client)
    assert result == "Skipped: Claude API call failed (the API key was rejected)."
