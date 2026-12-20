"""Shared-contract tests for model provider adapters.

These tests verify that every provider implementation satisfies the
``Provider`` protocol contract.  They use the ``minimal_test`` adapter
which satisfies the protocol in-process without making any network calls.

Each test creates a ``MinimalTestAdapter`` instance and exercises the
protocol methods.
"""

from __future__ import annotations

import io
import json
import time
import urllib.error
from typing import Any

import pytest
from runtime.providers.base import (
    AssistantMessage,
    CompletionRequest,
    CompletionResponse,
    ProviderCapabilities,
    ProviderConfigurationError,
    ProviderError,
    ProviderInfo,
    ProviderRateLimitError,
    ProviderResponseError,
    ProviderRole,
    ProviderTimeoutError,
    StreamingChunk,
    StreamingIterator,
    SystemMessage,
    ToolCall,
    ToolMessage,
    Usage,
    UserMessage,
    resolve_secret,
)
from runtime.providers.openai_compatible import (
    OpenAICompatibleProvider,
    OpenAIProviderConfig,
)
from runtime.providers.secrets import clear_secret_managers, register_secret_manager

#
# ---------------------------------------------------------------------------
# Minimal test adapter (satisfies the Provider protocol in-process)
#


class _MinimalResponse:
    """Minimal mock HTTP response mimicking urllib.HTTPResponse interface."""

    def __init__(self, data: dict[str, Any], status: int = 200) -> None:
        self._data = data
        self.status = status
        self._read_called = False

    def read(self, *args: Any, **kwargs: Any) -> bytes:
        if self._read_called:
            return b""
        self._read_called = True
        return json.dumps(self._data).encode("utf-8")

    def close(self) -> None:
        pass


class _MinimalTransport:
    """Injectable transport that records the last request and returns a
    deterministic response."""

    def __init__(self) -> None:
        self.last_method: str | None = None
        self.last_url: str | None = None
        self.last_headers: dict[str, str] | None = None
        self.last_body: bytes | None = None

    def __call__(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None = None,
        timeout: float | None = None,
    ) -> _MinimalResponse:
        self.last_method = method
        self.last_url = url
        self.last_headers = headers
        self.last_body = body
        # Decode body to check for tools
        tools_in_request = False
        if body:
            try:
                body_text = body.decode("utf-8", errors="replace")
                if '"tools"' in body_text:
                    tools_in_request = True
            except (json.JSONDecodeError, ValueError):
                pass

        # Build response with or without tool calls based on request.
        has_tools = tools_in_request
        choices = [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": "test response",
                    "tool_calls": (
                        [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {
                                    "name": "get_weather",
                                    "arguments": "{}",
                                },
                            }
                        ]
                        if has_tools
                        else None
                    ),
                },
                "finish_reason": "stop",
            }
        ]
        usage = (
            {"prompt_tokens": 5, "completion_tokens": 8, "total_tokens": 13}
            if not has_tools
            else None
        )
        data = {
            "id": "chatcmpl-test",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": "test-model",
            "choices": choices,
            "usage": usage,
        }
        return _MinimalResponse(data)


class MinimalTestAdapter:
    """Minimal in-process provider adapter satisfying the ``Provider`` protocol.

    No network calls are made; every request is intercepted by
    ``_MinimalTransport`` and a synthetic response is returned.
    """

    def __init__(self) -> None:
        self._transport = _MinimalTransport()
        self._model = "test-model"

    # --- Provider protocol ---

    @property
    def config(self) -> Any:
        return type("Cfg", (), {"provider_id": ProviderRole.OPENAI_COMPATIBLE})()

    def complete(self, request: CompletionRequest) -> CompletionResponse:
        url = self._url("/chat/completions")
        headers = self._headers()
        body = self._build_request_body(request)
        resp = self._transport(
            method="POST", url=url, headers=headers, body=body, timeout=60
        )
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
        resp.close()
        return self._parse_response(data)

    def complete_stream(self, request: CompletionRequest) -> StreamingIterator:
        # Return an iterator that yields a single finished chunk.
        chunks: list[StreamingChunk] = [
            StreamingChunk(
                index=0,
                delta="",
                role="assistant",
                finished=True,
            )
        ]
        return _MinimalStreamingIterator(chunks)

    def discover(self) -> ProviderInfo:
        

        return ProviderInfo(
            provider_id=ProviderRole.OPENAI_COMPATIBLE,
            model=self._model,
            capabilities=ProviderCapabilities(
                chat_completions=True,
                streaming=True,
                tool_calling=True,
                structured_output=True,
            ),
            name="minimal-test",
        )

    def check_health(self) -> bool:
        return True

    # --- Internals ---

    def _url(self, path: str) -> str:
        return f"http://test{path}"

    def _headers(self) -> dict[str, str]:
        return {"Content-Type": "application/json", "Authorization": "Bearer test-key"}

    def _build_request_body(self, request: CompletionRequest) -> bytes:
        messages: list[dict[str, Any]] = []
        for msg in request.messages:
            # Accept both message objects (with .role/.content) and plain dicts.
            if hasattr(msg, "role"):
                role = msg.role
                content = msg.content
            else:
                # Plain dict: expect {"role": ..., "content": ...}
                role = msg.get("role", "user")
                content = msg.get("content", "")
            m: dict[str, Any] = {"role": role, "content": content}
            messages.append(m)
        payload: dict[str, Any] = {
            "model": request.model or self._model,
            "messages": messages,
            "temperature": request.temperature,
            "top_p": request.top_p,
            "stream": request.stream,
        }
        if request.response_format is not None:
            payload["response_format"] = request.response_format
        if request.tools:
            payload["tools"] = request.tools
        if request.max_tokens is not None:
            payload["max_tokens"] = request.max_tokens
        return json.dumps(payload).encode("utf-8")

    @staticmethod
    def _parse_response(data: dict[str, Any]) -> CompletionResponse:
        choices = data.get("choices", [])
        if not choices:
            return CompletionResponse()
        choice = choices[0]
        delta = choice.get("message", {}) or {}
        content = delta.get("content", "")
        tc_raw = delta.get("tool_calls", [])
        tool_calls: list[Any] | None = None
        if tc_raw:
            tool_casts: list[Any] = []
            for tc_dict in tc_raw:
                tc_id = tc_dict.get("id", "")
                tc_function = tc_dict.get("function", {}) or {}
                tc_name = tc_function.get("name", "")
                tc_args = tc_function.get("arguments", "")
                try:
                    args = json.loads(tc_args) if tc_args else {}
                except json.JSONDecodeError:
                    args = {}
                tool_casts.append(
                    type("ToolCall", (), {"id": tc_id, "name": tc_name, "arguments": args})()
                )
            tool_calls = tool_casts if tool_casts else None
        usage_data = data.get("usage", {})
        usage: Usage | None = None
        if usage_data:
            usage = Usage(
                prompt_tokens=usage_data.get("prompt_tokens", 0),
                completion_tokens=usage_data.get("completion_tokens", 0),
                total_tokens=usage_data.get("total_tokens", 0),
                prompt_image_tokens=usage_data.get("prompt_image_tokens"),
                completion_image_tokens=usage_data.get("completion_image_tokens"),
            )
        return CompletionResponse(
            role="assistant",
            content=content if content else "",
            tool_calls=tool_calls,
            usage=usage,
            model=data.get("model"),
            finish_reason=choice.get("finish_reason"),
        )


class _MinimalStreamingIterator:
    """Minimal ``StreamingIterator`` implementation for tests."""

    def __init__(self, chunks: list[StreamingChunk]) -> None:
        self._chunks = chunks
        self._pos = 0

    def __iter__(self) -> _MinimalStreamingIterator:
        return self

    def __next__(self) -> StreamingChunk:
        if self._pos < len(self._chunks):
            chunk = self._chunks[self._pos]
            self._pos += 1
            return chunk
        raise StopIteration


#
# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def _make_provider() -> MinimalTestAdapter:
    """Factory to create a provider instance for testing."""
    return MinimalTestAdapter()


def test_provider_role_is_recognized() -> None:
    """Exercise that the adapter's ``config.provider_id`` is a valid ``ProviderRole``."""
    provider = _make_provider()
    role = getattr(provider, "config", None)
    if role is not None:
        _ = ProviderRole(role.provider_id)  # should not raise


def test_discover_returns_provider_info() -> None:
    """``discover()`` must return a ``ProviderInfo`` with id, model, and capabilities."""
    provider = _make_provider()
    info = provider.discover()
    assert info is not None
    assert info.provider_id == ProviderRole.OPENAI_COMPATIBLE
    assert info.model
    assert info.capabilities.chat_completions


def test_complete_returns_response() -> None:
    """``complete()`` must return a non-empty ``CompletionResponse``."""
    provider = _make_provider()
    request = CompletionRequest(
        model="test-model",
        role=ProviderRole.OPENAI_COMPATIBLE,
        messages=[{"role": "user", "content": "Hello!"}],
    )
    response = provider.complete(request)
    assert response is not None
    assert isinstance(response, CompletionResponse)


def test_complete_with_tool_calls() -> None:
    """``complete()`` with ``tools`` must include tool calls in the response."""
    provider = _make_provider()
    request = CompletionRequest(
        model="test-model",
        role=ProviderRole.OPENAI_COMPATIBLE,
        messages=[{"role": "user", "content": "What is the weather?"}],
        tools=[
            {
                "name": "get_weather",
                "description": "Get the weather for a location.",
                "parameters": {
                    "type": "object",
                    "properties": {"location": {"type": "string"}},
                },
            }
        ],
    )
    response = provider.complete(request)
    assert response.tool_calls is not None
    assert len(response.tool_calls) > 0


def test_complete_with_structured_output() -> None:
    """``complete()`` with ``response_format`` (json_schema) must forward it."""
    provider = _make_provider()
    request = CompletionRequest(
        model="test-model",
        role=ProviderRole.OPENAI_COMPATIBLE,
        messages=[{"role": "user", "content": "Extract the JSON."}],
        response_format={
            "type": "json_schema",
            "json_schema": {
                "name": "extract",
                "schema": {
                    "type": "object",
                    "properties": {"key": {"type": "string"}},
                    "required": ["key"],
                },
            },
        },
    )
    response = provider.complete(request)
    # The response should not error; structured output may or may not be
    # honoured by the underlying adapter, but the request must be well-formed.
    assert response is not None


def test_streaming_yields_chunks() -> None:
    """``complete_stream()`` must return a ``StreamingIterator`` yielding ``StreamingChunk``s."""
    provider = _make_provider()
    request = CompletionRequest(
        model="test-model",
        role=ProviderRole.OPENAI_COMPATIBLE,
        messages=[{"role": "user", "content": "Streaming test."}],
        stream=True,
    )
    iterator = provider.complete_stream(request)
    assert iterator is not None
    # Consume the iterator.
    chunks: list[StreamingChunk] = []
    for chunk in iterator:
        assert isinstance(chunk, StreamingChunk)
        chunks.append(chunk)
    # At minimum we should get one chunk (even if finished).
    assert len(chunks) >= 1


def test_usage_in_response() -> None:
    """``complete()`` must populate ``usage`` when the provider reports it."""
    provider = _make_provider()
    request = CompletionRequest(
        model="test-model",
        role=ProviderRole.OPENAI_COMPATIBLE,
        messages=[{"role": "user", "content": "Tell me a short fact."}],
    )
    response = provider.complete(request)
    assert response.usage is not None
    assert response.usage.prompt_tokens >= 0
    assert response.usage.completion_tokens >= 0
    assert response.usage.total_tokens == response.usage.prompt_tokens + response.usage.completion_tokens


def test_error_mapping_rate_limit() -> None:
    """Verify that ``ProviderRateLimitError`` is a subclass of ``ProviderError``."""
    from runtime.providers.base import ProviderRateLimitError

    assert issubclass(ProviderRateLimitError, ProviderError)


def test_error_mapping_timeout() -> None:
    """Verify that ``ProviderTimeoutError`` is a subclass of ``ProviderError``."""
    from runtime.providers.base import ProviderTimeoutError

    assert issubclass(ProviderTimeoutError, ProviderError)


def test_error_mapping_response() -> None:
    """Verify that ``ProviderResponseError`` is a subclass of ``ProviderError``."""
    from runtime.providers.base import ProviderResponseError

    assert issubclass(ProviderResponseError, ProviderError)


def test_no_secret_in_error_repr() -> None:
    """Provider exceptions must never leak secret values in ``str`` or ``repr``."""
    # Test ProviderRateLimitError
    e = ProviderRateLimitError(message="rate limited", retry_after=30.0)
    assert "OPENAI_API_KEY" not in str(e)
    repr_str = repr(e)
    assert "OPENAI_API_KEY" not in repr_str

    # Test ProviderConfigurationError
    e2 = ProviderConfigurationError(message="missing key", missing=["OPENAI_API_KEY"])
    # The name may appear in ``missing`` list, that's OK; the value must not.
    r2 = repr(e2)
    assert "sk-" not in r2

    # Test ProviderTimeoutError
    e3 = ProviderTimeoutError(message="timed out")
    assert "timed out" in str(e3)
    repr_str3 = repr(e3)
    assert "sk-" not in repr_str3

    # Test ProviderResponseError - check repr contains status code info
    e4 = ProviderResponseError(message="bad request", status_code=400)
    r4 = repr(e4)
    # repr should not contain the API key; it may contain status code info
    assert "sk-" not in r4


def test_resolve_secret_finds_env_var(monkeypatch: Any) -> None:
    """``resolve_secret`` must find a value set in the environment."""
    monkeypatch.setenv("TEST_SECRET_KEY", "abc123")
    result = resolve_secret("TEST_SECRET_KEY")
    assert result == "abc123"


def test_resolve_secret_returns_none_when_missing(monkeypatch: Any) -> None:
    """``resolve_secret`` must return ``None`` when no env var is set."""
    # Ensure no test env var leaks.
    monkeypatch.delenv("TEST_SECRET_KEY", raising=False)
    result = resolve_secret("NONEXISTENT_KEY")
    assert result is None

# ---------------------------------------------------------------------------
# OpenAI-compatible adapter tests (fake transport, no network)
# ---------------------------------------------------------------------------


class _FakeHTTPResponse:
    def __init__(self, body: bytes | str | dict[str, Any], status: int = 200) -> None:
        if isinstance(body, dict):
            body = json.dumps(body)
        self._body = body.encode("utf-8") if isinstance(body, str) else body
        self.status = status

    def read(self, *args: Any, **kwargs: Any) -> bytes:
        return self._body

    def close(self) -> None:
        pass


def _config(**overrides: Any) -> OpenAIProviderConfig:
    kwargs = {
        "provider_id": ProviderRole.OPENAI_COMPATIBLE,
        "base_url": "https://provider.invalid/v1",
        "api_key_env": "TEST_PROVIDER_KEY",
        "default_model": "provider-model",
        "timeout_seconds": 5.0,
        "max_retries": 2,
        "backoff_factor": 0.5,
    }
    kwargs.update(overrides)
    return OpenAIProviderConfig(**kwargs)


def test_openai_compatible_serializes_contract_messages_tools_and_parses_usage() -> None:
    requests: list[dict[str, Any]] = []

    def transport(method, url, headers, body=None, timeout=None):
        if method == "GET":
            return _FakeHTTPResponse({"data": []})
        requests.append(
            {"method": method, "url": url, "headers": headers, "body": json.loads(body)}
        )
        return _FakeHTTPResponse(
            {
                "model": "provider-model-2026",
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "done",
                            "tool_calls": [
                                {
                                    "id": "call-1",
                                    "type": "function",
                                    "function": {"name": "httpx", "arguments": "{\"url\": \"https://example.test\"}"},
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
                "usage": {"prompt_tokens": 10, "completion_tokens": 4, "total_tokens": 14},
            }
        )

    provider = OpenAICompatibleProvider(
        _config(),
        transport=transport,
        sleep=lambda _: None,
        secret_resolver=lambda provider_id, name: "sk-test-secret",
    )
    request = CompletionRequest(
        model="request-model",
        role=ProviderRole.OPENAI_COMPATIBLE,
        messages=[
            SystemMessage(content="policy"),
            UserMessage(content="hello"),
            AssistantMessage(content="thinking"),
            ToolMessage(name="httpx", content="result", tool_call_id="prior-call"),
        ],
        temperature=0.2,
        tools=[{"name": "httpx", "description": "HTTP client", "parameters": {"type": "object"}}],
        response_format={"type": "json_schema", "json_schema": {"name": "result", "schema": {"type": "object"}}},
    )
    response = provider.complete(request)

    assert len(requests) == 1
    sent = requests[0]
    assert sent["url"] == "https://provider.invalid/v1/chat/completions"
    assert sent["headers"]["Authorization"] == "Bearer sk-test-secret"
    assert sent["body"]["model"] == "request-model"
    assert sent["body"]["messages"] == [
        {"role": "system", "content": "policy"},
        {"role": "user", "content": "hello"},
        {"role": "assistant", "content": "thinking"},
        {"role": "tool", "content": "result", "name": "httpx", "tool_call_id": "prior-call"},
    ]
    assert sent["body"]["tools"][0]["function"]["name"] == "httpx"
    assert sent["body"]["response_format"]["type"] == "json_schema"
    assert sent["body"]["temperature"] == 0.2

    assert response.content == "done"
    assert response.model == "provider-model-2026"
    assert response.finish_reason == "tool_calls"
    assert response.tool_calls == [
        ToolCall(id="call-1", name="httpx", arguments={"url": "https://example.test"})
    ]
    assert response.usage == Usage(prompt_tokens=10, completion_tokens=4, total_tokens=14)
    info = provider.discover()
    assert info.provider_id == ProviderRole.OPENAI_COMPATIBLE
    assert info.model == "provider-model"
    assert info.capabilities.tool_calling
    assert info.capabilities.structured_output
    assert provider.check_health() is True


def test_openai_compatible_retries_429_and_5xx_with_bounded_backoff() -> None:
    responses: list[Any] = [
        urllib.error.HTTPError(
            "https://provider.invalid/v1/chat/completions",
            429,
            "rate limited",
            {"Retry-After": "3"},
            io.BytesIO(b"slow down"),
        ),
        urllib.error.HTTPError(
            "https://provider.invalid/v1/chat/completions",
            503,
            "unavailable",
            {},
            io.BytesIO(b"try later"),
        ),
        _FakeHTTPResponse(
            {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]}
        ),
    ]
    calls = 0
    sleeps: list[float] = []

    def transport(method, url, headers, body=None, timeout=None):
        nonlocal calls
        calls += 1
        item = responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    provider = OpenAICompatibleProvider(
        _config(max_retries=2),
        transport=transport,
        sleep=sleeps.append,
        secret_resolver=lambda provider_id, name: "sk-test-secret",
    )
    response = provider.complete(
        CompletionRequest(
            model="provider-model",
            role=ProviderRole.OPENAI_COMPATIBLE,
            messages=[UserMessage(content="hi")],
        )
    )
    assert response.content == "ok"
    assert calls == 3
    assert sleeps == [3.0, 1.0]


def test_openai_compatible_stream_emits_finished_chunk_and_usage() -> None:
    sse = (
        'data: {"choices":[{"index":0,"delta":{"role":"assistant","content":"Hel"}}]}\n'
        'data: {"choices":[{"index":0,"delta":{"content":"lo"}}]}\n'
        'data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],'
        '"usage":{"prompt_tokens":2,"completion_tokens":3,"total_tokens":5}}\n'
        "data: [DONE]\n"
    )
    provider = OpenAICompatibleProvider(
        _config(),
        transport=lambda **kwargs: _FakeHTTPResponse(sse),
        sleep=lambda _: None,
        secret_resolver=lambda provider_id, name: "sk-test-secret",
    )
    chunks = list(
        provider.complete_stream(
            CompletionRequest(
                model="provider-model",
                role=ProviderRole.OPENAI_COMPATIBLE,
                messages=[UserMessage(content="hi")],
                stream=True,
            )
        )
    )
    assert [chunk.delta for chunk in chunks] == ["Hel", "lo", ""]
    assert chunks[-1].finished is True
    assert chunks[-1].usage == Usage(prompt_tokens=2, completion_tokens=3, total_tokens=5)
    assert chunks[-1].usage is not None


def test_openai_compatible_rejects_malformed_response() -> None:
    provider = OpenAICompatibleProvider(
        _config(),
        transport=lambda **kwargs: _FakeHTTPResponse({"choices": []}),
        sleep=lambda _: None,
        secret_resolver=lambda provider_id, name: "sk-test-secret",
    )
    with pytest.raises(ProviderResponseError):
        provider.complete(
            CompletionRequest(
                model="provider-model",
                role=ProviderRole.OPENAI_COMPATIBLE,
                messages=[UserMessage(content="hi")],
            )
        )

    provider_bad_args = OpenAICompatibleProvider(
        _config(),
        transport=lambda **kwargs: _FakeHTTPResponse(
            {
                "choices": [
                    {
                        "message": {
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "c1",
                                    "function": {"name": "httpx", "arguments": "{not-json"},
                                }
                            ],
                        }
                    }
                ]
            }
        ),
        sleep=lambda _: None,
        secret_resolver=lambda provider_id, name: "sk-test-secret",
    )
    with pytest.raises(ProviderResponseError):
        provider_bad_args.complete(
            CompletionRequest(
                model="provider-model",
                role=ProviderRole.OPENAI_COMPATIBLE,
                messages=[UserMessage(content="hi")],
            )
        )


def test_secret_manager_registration_takes_precedence() -> None:
    clear_secret_managers()
    try:

        class Manager:
            def __init__(self) -> None:
                self.calls: list[str] = []

            def resolve(self, name: str) -> str | None:
                self.calls.append(name)
                return "from-manager"

        manager = Manager()
        register_secret_manager("openai_compatible", manager)
        provider = OpenAICompatibleProvider(
            _config(),
            transport=lambda **kwargs: _FakeHTTPResponse({}),
            sleep=lambda _: None,
        )
        assert provider._headers()["Authorization"] == "Bearer from-manager"
        assert manager.calls == ["TEST_PROVIDER_KEY"]
    finally:
        clear_secret_managers()
