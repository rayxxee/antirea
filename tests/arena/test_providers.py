"""Offline tests for arena.providers."""

import pytest

from arena.config import LLMProviderConfig
from arena.providers import (
    PROVIDERS,
    ClaudeProvider,
    GeminiProvider,
    LLMMessage,
    LLMResponse,
    MockLLMProvider,
    OllamaProvider,
    OpenAIProvider,
    create_provider,
)


def test_provider_registry_contains_expected_backends():
    assert {"gemini", "claude", "openai", "ollama", "mock"} <= set(PROVIDERS.keys())
    assert isinstance(create_provider(LLMProviderConfig(provider="gemini")), GeminiProvider)
    assert isinstance(create_provider(LLMProviderConfig(provider="claude")), ClaudeProvider)
    assert isinstance(create_provider(LLMProviderConfig(provider="openai")), OpenAIProvider)
    assert isinstance(create_provider(LLMProviderConfig(provider="ollama")), OllamaProvider)


def test_unknown_provider_raises():
    with pytest.raises(ValueError, match="Unknown LLM provider"):
        create_provider(LLMProviderConfig(provider="nonexistent"))


def test_mock_provider_script_and_history():
    p = create_provider(
        LLMProviderConfig(provider="mock", model="test-model"),
        script=[LLMResponse(text="FINAL_ANSWER: ABC", input_tokens=12, output_tokens=8)],
    )
    assert isinstance(p, MockLLMProvider)
    resp = p.complete([LLMMessage(role="user", content="hello")])
    assert resp.text == "FINAL_ANSWER: ABC"
    assert resp.total_tokens == 20
    assert len(p.call_history) == 1
