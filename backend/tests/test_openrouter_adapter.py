import io
import json
import urllib.error

import pytest
from runtime.providers.openrouter import (
    ModelRateLimitError,
    OpenRouterAdapter,
)


class _FakeHTTPResponse:
    def __init__(self, payload: dict):
        self._data = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_openrouter_parses_tool_calls_and_usage(monkeypatch):
    fake_payload = {
        "id": "gen-123",
        "model": "anthropic/claude-sonnet-4",
        "choices": [
            {
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "httpx",
                                "arguments": '{"targets": ["http://192.168.178.39:3000"]}',
                            },
                        }
                    ],
                },
            }
        ],
        "usage": {"prompt_tokens": 120, "completion_tokens": 35, "total_tokens": 155},
    }

    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda req, timeout=60.0: _FakeHTTPResponse(fake_payload),
    )

    adapter = OpenRouterAdapter(api_key="sk-or-v1-test")
    result = adapter.complete(
        model="anthropic/claude-sonnet-4",
        messages=[{"role": "user", "content": "Probe Juice Shop"}],
    )

    assert result.provider == "openrouter"
    assert result.total_tokens == 155
    assert len(result.tool_calls) == 1
    assert result.tool_calls[0].name == "httpx"
    assert result.tool_calls[0].arguments == {"targets": ["http://192.168.178.39:3000"]}


def test_openrouter_retries_on_429_and_raises_after_exhaustion(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda _: None)

    def _raise_429(req, timeout=60.0):
        raise urllib.error.HTTPError(
            url="https://openrouter.ai",
            code=429,
            msg="Too Many Requests",
            hdrs=None,  # type: ignore[arg-type]
            fp=io.BytesIO(b'{"error": "rate_limited"}'),
        )

    monkeypatch.setattr("urllib.request.urlopen", _raise_429)

    adapter = OpenRouterAdapter(api_key="sk-or-v1-test", max_retries=1)
    with pytest.raises(ModelRateLimitError):
        adapter.complete(
            model="openai/gpt-4o-mini",
            messages=[{"role": "user", "content": "Hello"}],
        )



def test_openrouter_provider_adapter_conforms_to_worker_contract(monkeypatch):
    from runtime.providers.base import (
        CompletionRequest,
        ProviderRole,
        SystemMessage,
        UserMessage,
    )
    from runtime.providers.openrouter import OpenRouterProvider, OpenRouterProviderConfig

    captured = {}

    def _urlopen(req, timeout=60.0):
        captured["url"] = req.full_url
        captured["body"] = json.loads(req.data.decode("utf-8"))
        return _FakeHTTPResponse(
            {
                "id": "gen-456",
                "model": "anthropic/claude-sonnet-4",
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {"role": "assistant", "content": '{"summary":"ok"}'},
                    }
                ],
                "usage": {"prompt_tokens": 10, "completion_tokens": 4, "total_tokens": 14},
            }
        )

    monkeypatch.setattr("urllib.request.urlopen", _urlopen)
    config = OpenRouterProviderConfig(
        base_url="https://openrouter.ai",
        default_model="openrouter/auto",
        timeout_seconds=5,
        max_retries=0,
    )
    adapter = OpenRouterAdapter(api_key="sk-test", base_url=config.base_url, max_retries=0)
    provider = OpenRouterProvider(config=config, model="anthropic/claude-sonnet-4", adapter=adapter)

    assert provider.config.provider_id == ProviderRole.OPENROUTER
    assert provider.discover().provider_id == ProviderRole.OPENROUTER
    assert provider.discover().capabilities.structured_output is True

    request = CompletionRequest(
        model="anthropic/claude-sonnet-4",
        role=ProviderRole.OPENROUTER,
        messages=[SystemMessage(content="sys"), UserMessage(content="hello")],
        temperature=0.2,
        response_format={
            "type": "json_schema",
            "json_schema": {"name": "result", "schema": {"type": "object"}},
        },
    )
    response = provider.complete(request)

    assert captured["url"] == "https://openrouter.ai/api/v1/chat/completions"
    body = captured["body"]
    assert body["model"] == "anthropic/claude-sonnet-4"
    assert body["messages"] == [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "hello"},
    ]
    assert body["response_format"]["type"] == "json_schema"
    assert response.content == '{"summary":"ok"}'
    assert response.model == "anthropic/claude-sonnet-4"
    assert response.usage.total_tokens == 14


def test_openrouter_provider_serializes_tool_definitions_and_tool_messages(monkeypatch):
    from runtime.providers.base import (
        AssistantMessage,
        CompletionRequest,
        ProviderRole,
        SystemMessage,
        ToolMessage,
        UserMessage,
    )
    from runtime.providers.base import ToolCall as ContractToolCall
    from runtime.providers.openrouter import OpenRouterProvider, OpenRouterProviderConfig

    captured = {}

    def _urlopen(req, timeout=60.0):
        captured["body"] = json.loads(req.data.decode("utf-8"))
        return _FakeHTTPResponse(
            {
                "id": "gen-tool",
                "model": "openrouter/auto",
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {"role": "assistant", "content": '{"summary":"ok"}'},
                    }
                ],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            }
        )

    monkeypatch.setattr("urllib.request.urlopen", _urlopen)
    config = OpenRouterProviderConfig(
        base_url="https://openrouter.ai",
        default_model="openrouter/auto",
        timeout_seconds=5,
        max_retries=0,
    )
    adapter = OpenRouterAdapter(api_key="sk-test", base_url=config.base_url, max_retries=0)
    provider = OpenRouterProvider(config=config, model="openrouter/auto", adapter=adapter)
    request = CompletionRequest(
        model="openrouter/auto",
        role=ProviderRole.OPENROUTER,
        messages=[
            SystemMessage(content="sys"),
            UserMessage(content="probe"),
            AssistantMessage(
                content="",
                tool_calls=[
                    ContractToolCall(
                        id="call_1",
                        name="httpx",
                        arguments={"targets": ["https://inscope.example.local"]},
                    )
                ],
            ),
            ToolMessage(
                name="httpx",
                content='{"status":"succeeded"}',
                tool_call_id="call_1",
            ),
        ],
        tools=[
            {
                "name": "httpx",
                "description": "HTTP prober",
                "parameters": {"type": "object", "properties": {}},
            }
        ],
        tool_choice="auto",
    )

    provider.complete(request)

    body = captured["body"]
    assert body["tools"] == [
        {
            "type": "function",
            "function": {
                "name": "httpx",
                "description": "HTTP prober",
                "parameters": {"type": "object", "properties": {}},
            },
        }
    ]
    assert body["messages"][2]["role"] == "assistant"
    assert body["messages"][2]["content"] is None
    assert body["messages"][2]["tool_calls"][0] == {
        "id": "call_1",
        "type": "function",
        "function": {
            "name": "httpx",
            "arguments": '{"targets": ["https://inscope.example.local"]}',
        },
    }
    assert body["messages"][3] == {
        "role": "tool",
        "content": '{"status":"succeeded"}',
        "tool_call_id": "call_1",
        "name": "httpx",
    }


def test_registry_returns_openrouter_provider_with_selected_model(monkeypatch):
    from django.test import override_settings
    from runtime.providers.openrouter import OpenRouterProvider
    from runtime.providers.registry import get_provider

    with override_settings(OPENROUTER_API_KEY="sk-test", OPENROUTER_BASE_URL="https://openrouter.ai"):
        monkeypatch.delenv("METIS_DEFAULT_PROVIDER", raising=False)
        provider = get_provider("openrouter", model="openai/gpt-4o-mini")

    assert isinstance(provider, OpenRouterProvider)
    assert provider.model == "openai/gpt-4o-mini"
    assert provider.config.default_model == "openai/gpt-4o-mini"
    assert provider.config.provider_id.value == "openrouter"
    assert provider._adapter.base_url == "https://openrouter.ai/api/v1"
