"""Optional 3-sentence analyst summary from the Claude API.

Only the extracted indicators are sent (domains, auth results, defanged
URLs, attachment names and hashes, findings). The raw email, the body text
and the full headers never leave the machine.
"""

import json
import os

MODEL = "claude-sonnet-5-5"
MAX_TOKENS = 4000

SYSTEM_PROMPT = (
    "You are helping a security analyst triage a reported email. You get a "
    "JSON list of indicators that a rule-based tool already extracted, not "
    "the email itself. Write exactly three sentences for the ticket: what "
    "kind of email this most likely is, the strongest evidence, and the "
    "next step for the analyst. Plain text, no lists, no markdown. Keep "
    "URLs defanged as given. Do not invent indicators that are not in the "
    "JSON."
)


def summarize(indicators: dict, client=None) -> str:
    """Return the summary text, or a short note saying why it was skipped.

    Never raises for API problems: triage results are still useful without
    the summary, so errors turn into a note instead of a crash.
    """
    if client is None:
        if not os.environ.get("ANTHROPIC_API_KEY"):
            return "Skipped: ANTHROPIC_API_KEY is not set."
        try:
            import anthropic
        except ImportError:
            return "Skipped: the anthropic package is not installed (pip install -r requirements.txt)."
        client = anthropic.Anthropic()

    try:
        response = client.beta.messages.create(
            model=MODEL,
            max_tokens=MAX_TOKENS,
            # A short summary does not need deep reasoning.
            output_config={"effort": "low"},
            # If the model declines, let the API retry on its default fallback model.
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": json.dumps(indicators, indent=2)}],
        )
    except Exception as exc:  # any failure here must not stop the triage
        return f"Skipped: Claude API call failed ({_describe(exc)})."

    if response.stop_reason == "refusal":
        return "Skipped: the model declined to summarize these indicators."
    text = " ".join(block.text for block in response.content if block.type == "text").strip()
    return text or "Skipped: the model returned an empty summary."


def _describe(exc: Exception) -> str:
    try:
        import anthropic
    except ImportError:
        return type(exc).__name__
    if isinstance(exc, anthropic.AuthenticationError):
        return "the API key was rejected"
    if isinstance(exc, anthropic.RateLimitError):
        return "rate limited, try again later"
    if isinstance(exc, anthropic.APIStatusError):
        return f"HTTP {exc.status_code}"
    if isinstance(exc, anthropic.APIConnectionError):
        return "could not reach the API"
    return type(exc).__name__
