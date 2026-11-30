import os


def mock_llm(prompt: str) -> str:
    """Offline stand-in so the pipeline runs without an API key."""
    body = prompt.split("\n\n", 1)[-1].replace("\n", " ")
    return "Summary of note: " + body[:200]


def call_llm(prompt: str) -> str:
    """Use the Anthropic API when ANTHROPIC_API_KEY is set, otherwise the mock.

    NOTE: the live-API branch has not been exercised in the test suite (it needs a key).
    """
    if not os.environ.get("ANTHROPIC_API_KEY"):
        return mock_llm(prompt)
    import anthropic  # imported lazily so the core package needs no dependencies
    client = anthropic.Anthropic()
    msg = client.messages.create(model=os.environ.get("PII_LLM_MODEL", "claude-sonnet-5-5"),
                                 max_tokens=500, messages=[{"role": "user", "content": prompt}])
    return "".join(b.text for b in msg.content if getattr(b, "type", "") == "text")
