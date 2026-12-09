from __future__ import annotations

import pytest

from spa.triage import factory
from spa.triage.factory import infer_provider

ANTHROPIC_KEY = "sk-ant-api03-" + "x" * 24
DEEPSEEK_KEY = "sk-" + "a1b2c3d4" * 4


class _RecordingClient:
    def __init__(self, **kwargs):
        self.kwargs = kwargs


def test_infer_provider_detects_anthropic_keys():
    assert infer_provider(ANTHROPIC_KEY) == "anthropic"


def test_infer_provider_detects_deepseek_keys():
    assert infer_provider(DEEPSEEK_KEY) == "deepseek"


def test_infer_provider_rejects_unrecognized_key_formats():
    for bad in ("", "random", "sk", "SK-ant-", "skx-"):
        with pytest.raises(RuntimeError, match="Can't tell which LLM provider"):
            infer_provider(bad)


def test_build_client_defaults_to_anthropic_for_an_anthropic_key(monkeypatch):
    monkeypatch.setenv("LLM_API_KEY", ANTHROPIC_KEY)
    monkeypatch.setattr("spa.triage.client.AnthropicClient", _RecordingClient)

    client = factory.build_client()

    assert isinstance(client, _RecordingClient)
    assert client.kwargs == {"api_key": ANTHROPIC_KEY}


def test_build_client_uses_deepseek_for_a_deepseek_key(monkeypatch):
    monkeypatch.setenv("LLM_API_KEY", DEEPSEEK_KEY)
    monkeypatch.setattr("spa.triage.deepseek_client.DeepSeekClient", _RecordingClient)

    client = factory.build_client()

    assert isinstance(client, _RecordingClient)
    assert client.kwargs == {"api_key": DEEPSEEK_KEY}


def test_build_client_without_a_key_explains_llm_api_key(monkeypatch):
    monkeypatch.delenv("LLM_API_KEY", raising=False)

    with pytest.raises(RuntimeError, match="LLM_API_KEY is not set"):
        factory.build_client()


def test_build_client_rejects_an_unrecognized_key_format(monkeypatch):
    monkeypatch.setenv("LLM_API_KEY", "some-other-format")

    with pytest.raises(RuntimeError, match="Can't tell which LLM provider"):
        factory.build_client()


def test_anthropic_client_requires_a_key(monkeypatch):
    from spa.triage.client import AnthropicClient

    monkeypatch.delenv("LLM_API_KEY", raising=False)

    with pytest.raises(RuntimeError, match="LLM_API_KEY is not set"):
        AnthropicClient()


def test_deepseek_client_requires_a_key(monkeypatch):
    from spa.triage.deepseek_client import DeepSeekClient

    monkeypatch.delenv("LLM_API_KEY", raising=False)

    with pytest.raises(RuntimeError, match="LLM_API_KEY is not set"):
        DeepSeekClient()
