"""OpenAI-compatible model provider adapter.

Uses stdlib ``urllib`` only — no third-party HTTP dependencies.

Configurable via:
  - ``METIS_PROVIDER`` / ``OPENAI_API_KEY`` environment variables
  - ``METIS_OPENAI_BASE_URL`` for the API endpoint base URL
  - ``METIS_OPENAI_MODEL`` for the default model name

Supported features:
  - Chat completions (non-streaming and SSE streaming)
  - Tool/function calling
  - Structured output via JSON Schema ``response_format``
  - Usage metadata reporting
  - Bounded retries on 429, 5xx, and transient errors with ``Retry-After`` support
  - Configurable timeout and backoff strategy
  - Injectable ``transport`` (HTTP callable) and ``sleep`` for testing
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, replace
from typing import Any

from .base import (
    AssistantMessage,
    CompletionRequest,
    CompletionResponse,
    ProviderCapabilities,
    ProviderConfigurationError,
    ProviderError,
    ProviderInfo,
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
)
from .secrets import resolve_provider_secret

#
# --- Helper utilities (injectable for testing) ---
#


def _default_sleep(seconds: float) -> None:
    """Default sleep implementation: ``time.sleep``.

    Concrete tests may replace this with a no-op or counting variant.
    """
    time.sleep(seconds)


def _default_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None = None,
    timeout: float | None = None,
) -> urllib.request.http.HTTPResponse:
    """Default transport: ``urllib.request.request``.

    Concrete tests may replace this with a mock that records calls or
    returns synthetic responses.
    """
    return urllib.request.urlopen(urllib.request.Request(url, data=body, headers=headers, method=method), timeout=timeout)


#
# --- Provider configuration and info ---
#


@dataclass(frozen=True)
class OpenAIModelMapping:
    """Map a logical model name to a provider-native model identifier.

    Some providers use different model names than the logical name used
    in the METIS conversation model.
    """

    logical: str  # e.g. "gpt-4o"
    provider: str  # e.g. "gpt-4o" (often the same) or "gpt-4o-mini"


@dataclass(frozen=True)
class OpenAIProviderConfig:
    """Configuration parsed for the OpenAI-compatible adapter."""

    provider_id: ProviderRole = ProviderRole.OPENAI_COMPATIBLE
    base_url: str = ""
    api_key_env: str = "OPENAI_API_KEY"
    default_model: str = "gpt-4o"
    # Tool call model mapping: which model supports tool calls.
    # If None, ``default_model`` is used for all calls.
    tool_call_model: str | None = None
    # Structured output model: which model supports json_schema
    # response_format. If None, ``default_model`` is used.
    structured_output_model: str | None = None
    timeout_seconds: float = 60.0
    max_retries: int = 2
    backoff_factor: float = 0.5


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ProviderConfigurationError(f"{name} must be a number.") from exc
    if value <= 0:
        raise ProviderConfigurationError(f"{name} must be positive.")
    return value


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ProviderConfigurationError(f"{name} must be an integer.") from exc
    if value < 0:
        raise ProviderConfigurationError(f"{name} must not be negative.")
    return value


def _parse_config() -> OpenAIProviderConfig:
    """Parse environment variables into an ``OpenAIProviderConfig``."""
    base_url = os.environ.get("METIS_OPENAI_BASE_URL", "").rstrip("/")
    api_key_env = os.environ.get("METIS_OPENAI_API_KEY_ENV", "OPENAI_API_KEY")
    default_model = (
        os.environ.get("METIS_DEFAULT_MODEL")
        or os.environ.get("METIS_OPENAI_MODEL")
        or "gpt-4o-mini"
    )
    tool_call_model = os.environ.get("METIS_OPENAI_TOOL_CALL_MODEL")
    structured_output_model = os.environ.get("METIS_OPENAI_STRUCTURED_OUTPUT_MODEL")

    return OpenAIProviderConfig(
        provider_id=ProviderRole.OPENAI_COMPATIBLE,
        base_url=base_url,
        api_key_env=api_key_env,
        default_model=default_model,
        tool_call_model=tool_call_model if tool_call_model else None,
        structured_output_model=structured_output_model if structured_output_model else None,
        timeout_seconds=_env_float("METIS_PROVIDER_TIMEOUT_SECONDS", 60.0),
        max_retries=_env_int("METIS_PROVIDER_MAX_RETRIES", 2),
    )


#
# --- HTTP transport wrapper with retry logic ---
#


class _RetryState:
    """Internal state for the retry loop."""

    def __init__(
        self,
        max_retries: int,
        backoff_factor: float,
        status_forcelist: tuple[int, ...],
        retry_after_priority: tuple[str, ...] = ("retry-after", "headers"),
    ) -> None:
        self.max_retries = max_retries
        self.backoff_factor = backoff_factor
        self.status_forcelist = status_forcelist
        self.retry_after_priority = retry_after_priority
        self.attempt = 0
        self.last_error: ProviderError | None = None


def _extract_retry_after(response: Any) -> float | None:
    """Extract the numeric ``Retry-After`` header value in seconds, if any."""
    headers = getattr(response, "headers", None)
    if headers is None:
        return None
    raw = headers.get("Retry-After")
    if raw is None:
        return None
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return None
    return value if value >= 0 else None


def _should_retry(
    state: _RetryState,
    exc: Exception | None = None,
    *,
    status_code: int | None = None,
) -> bool:
    """Determine whether the current attempt should be retried."""
    if state.attempt > state.max_retries:
        return False
    if exc is not None and isinstance(
        exc, (urllib.error.URLError, TimeoutError, urllib.error.HTTPException)
    ):
        return True
    return bool(status_code is not None and status_code in state.status_forcelist)


def _request_with_retries(
    transport: callable,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float,
    max_retries: int = 2,
    backoff_factor: float = 0.5,
    status_forcelist: tuple[int, ...] = (429, 500, 502, 503, 504),
    sleep_func: callable | None = None,
) -> Any:
    """Issue an HTTP request with bounded retries and Retry-After support."""
    sleep = sleep_func or _default_sleep
    state = _RetryState(
        max_retries=max_retries,
        backoff_factor=backoff_factor,
        status_forcelist=status_forcelist,
    )

    while True:
        state.attempt += 1
        attempt_index = state.attempt - 1
        try:
            return transport(method="POST", url=url, headers=headers, body=body, timeout=timeout)
        except urllib.error.HTTPError as exc:
            try:
                body_text = exc.read().decode("utf-8", errors="replace")[:2000]
            except (UnicodeDecodeError, ValueError, OSError):
                body_text = "<unreadable>"

            can_retry = _should_retry(state, status_code=exc.code)
            if exc.code == 429 and can_retry:
                retry_after = _extract_retry_after(exc)
                if retry_after is None:
                    retry_after = backoff_factor * (2 ** attempt_index)
                sleep(min(retry_after, 60))
                continue

            if exc.code in (500, 502, 503, 504) and can_retry:
                sleep(min(backoff_factor * (2 ** attempt_index), 60))
                continue

            request_id = None
            headers_obj = getattr(exc, "headers", None)
            if headers_obj is not None:
                request_id = headers_obj.get("X-Request-ID")
            raise ProviderResponseError(
                message=f"Provider error {exc.code}: {body_text}",
                status_code=exc.code,
                request_id=request_id,
            ) from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            if _should_retry(state, exc=exc):
                sleep(min(backoff_factor * (2 ** attempt_index), 60))
                continue
            raise ProviderTimeoutError(
                message=f"Provider request timed out after {timeout}s: {exc}"
            ) from exc


# --- Streaming helper: SSE parser ---
#


#
# --- Concrete adapter implementation ---
#


class OpenAICompatibleProvider:
    """OpenAI-compatible model provider adapter.

    Talks to any endpoint that speaks the OpenAI API shape (``/v1/chat/completions``
    or ``/chat/completions``) using ``urllib`` only.  No ``openai`` or
    ``anthropic`` SDK dependency.
    """

    def __init__(
        self,
        config: OpenAIProviderConfig | None = None,
        *,
        transport=None,
        sleep=None,
        secret_resolver=None,
    ) -> None:
        self._cfg = config or _parse_config()
        self._transport = transport or _default_transport
        self._sleep = sleep or _default_sleep
        self._secret_resolver = secret_resolver
        self._api_key = self._load_api_key()
        self._model = self._cfg.default_model
        self._base_url = self._cfg.base_url or "https://api.openai.com/v1"

    # ------------------------------------------------------------------
    # Configuration & secrets
    # ------------------------------------------------------------------

    def _load_api_key(self) -> str:
        """Load the API key from a secret manager or configured env variable."""
        if self._secret_resolver is not None:
            key = self._secret_resolver(self._cfg.provider_id.value, self._cfg.api_key_env)
        else:
            key = resolve_provider_secret(self._cfg.provider_id.value, self._cfg.api_key_env)
        if not key:
            raise ProviderConfigurationError(
                f"API key not found for '{self._cfg.api_key_env}'. "
                "Set it in the environment or register a secret manager.",
                missing=[self._cfg.api_key_env],
            )
        return key

    @property
    def config(self) -> OpenAIProviderConfig:
        return self._cfg

    @property
    def model(self) -> str:
        return self._model

    @model.setter
    def model(self, value: str) -> None:
        self._model = value

    def discover(self) -> ProviderInfo:
        return ProviderInfo(
            provider_id=self._cfg.provider_id,
            model=self._model,
            capabilities=ProviderCapabilities(
                chat_completions=True,
                streaming=True,
                tool_calling=True,
                structured_output=True,
                function_calling=True,
                sse_streaming=True,
            ),
            name="OpenAI-compatible",
        )

    def check_health(self) -> bool:
        try:
            resp = self._transport(
                method="GET",
                url=self._url("/models"),
                headers=self._headers(),
                body=None,
                timeout=min(self._cfg.timeout_seconds, 10.0),
            )
            try:
                return bool(getattr(resp, "status", 200) < 500)
            finally:
                close = getattr(resp, "close", None)
                if callable(close):
                    close()
        except Exception:  # noqa: BLE001 - health check reports boolean
            return False

    # ------------------------------------------------------------------
    # Core API: complete (non-streaming)
    # ------------------------------------------------------------------

    def complete(self, request: CompletionRequest) -> CompletionResponse:
        """Send a non-streaming completion request.

        Returns a full ``CompletionResponse`` after aggregating any
        internal streaming if the provider returns SSE but the caller
        asked for non-streaming.
        """
        url = self._url("/chat/completions")
        headers = self._headers()
        body = self._build_request_body(request)

        resp = _request_with_retries(
            transport=self._transport,
            url=url,
            headers=headers,
            body=body,
            timeout=self._cfg.timeout_seconds,
            max_retries=self._cfg.max_retries,
            backoff_factor=self._cfg.backoff_factor,
            sleep_func=self._sleep,
        )

        try:
            raw = resp.read().decode("utf-8", errors="replace")
        finally:
            close = getattr(resp, "close", None)
            if callable(close):
                close()
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ProviderResponseError("Provider returned invalid JSON.") from exc
        return self._parse_completion_response(data)

    # ------------------------------------------------------------------
    # Core API: complete_stream (SSE streaming)
    # ------------------------------------------------------------------

    def complete_stream(self, request: CompletionRequest) -> StreamingIterator:
        """Send a streaming completion request and return a chunk iterator.

        The returned object yields ``StreamingChunk`` instances until
        completion.  The iterator handles the SSE format and translates
        it into the shared contract shape.
        """
        url = self._url("/chat/completions")
        headers = self._headers()
        body = self._build_request_body(request)

        resp = _request_with_retries(
            transport=self._transport,
            url=url,
            headers=headers,
            body=body,
            timeout=self._cfg.timeout_seconds,
            max_retries=self._cfg.max_retries,
            backoff_factor=self._cfg.backoff_factor,
            sleep_func=self._sleep,
        )

        # Return an iterator that reads from the response body.
        # We close the response when the iterator is exhausted.
        return _SSEStreamIterator(resp, self._sleep)

    # ------------------------------------------------------------------
    # Helpers for building requests
    # ------------------------------------------------------------------

    def _url(self, path: str) -> str:
        """Build the full API URL."""
        base = self._base_url.rstrip("/")
        # Ensure no double slashes.
        base = base.removesuffix("/")
        return f"{base}{path}"

    def _headers(self) -> dict[str, str]:
        """Build request headers including authentication."""
        return {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._api_key}",
        }

    def _build_request_body(self, request: CompletionRequest) -> bytes:
        """Serialize a ``CompletionRequest`` into the provider's JSON body."""
        # Select the model per the request's role or fall back to config.
        model = getattr(request, "model", None) or self._model

        # Determine which model to use for tool calls vs. regular completion.
        # If the request carries its own ``tools`` list and no explicit
        # ``tool_choice`` override, we steer toward the tool-call-capable model.
        tools = request.tools or []
        use_tool_model = bool(tools and self._cfg.tool_call_model and not request.response_format)

        final_model = self._cfg.tool_call_model if use_tool_model else model

        # Build the messages list from the request.
        messages: list[dict[str, Any]] = []
        for msg in request.messages:
            if isinstance(msg, (SystemMessage, UserMessage)):
                m: dict[str, Any] = {"role": msg.role, "content": msg.content}
            elif isinstance(msg, AssistantMessage):
                m = {"role": "assistant", "content": msg.content}
                if msg.tool_calls:
                    if not msg.content:
                        m["content"] = None
                    m["tool_calls"] = [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {
                                "name": tc.name,
                                "arguments": json.dumps(tc.arguments, default=str),
                            },
                        }
                        for tc in msg.tool_calls
                    ]
            elif isinstance(msg, ToolMessage):
                m = {"role": "tool", "content": msg.content, "name": msg.name}
                if msg.tool_call_id:
                    m["tool_call_id"] = msg.tool_call_id
            else:
                m = {
                    "role": getattr(msg, "role", "user"),
                    "content": getattr(msg, "content", str(msg)),
                }
            messages.append(m)

        # Build the OpenAI-native payload.
        payload: dict[str, Any] = {
            "model": final_model,
            "messages": messages,
            "stream": request.stream,
        }
        if request.temperature is not None:
            payload["temperature"] = request.temperature
        if request.top_p is not None:
            payload["top_p"] = request.top_p

        # Structured output / JSON Schema support.
        if request.response_format is not None:
            # Translate the provider-agnostic ``response_format`` into the
            # provider-native ``response_format``.
            # OpenAI uses: {"type": "json_schema", "json_schema": {...}}
            payload["response_format"] = self._build_json_schema_response_format(request.response_format)  # type: ignore[attr-defined]

        # Tool calling.
        if tools:
            # Translate provider-agnostic tool definitions into OpenAI format.
            openai_tools = self._translate_tools(tools)
            payload["tools"] = openai_tools
            # If tool_choice is not set, let the model decide auto.
            if request.tool_choice is None:
                payload["tool_choice"] = "auto"
            else:
                payload["tool_choice"] = request.tool_choice

        # max_tokens and stop are optional; only set if provided.
        if request.max_tokens is not None:
            payload["max_tokens"] = request.max_tokens
        if request.stop is not None:
            payload["stop"] = request.stop

        return json.dumps(payload).encode("utf-8")

    @staticmethod
    def _build_json_schema_response_format(response_format: dict[str, Any]) -> dict[str, Any]:
        """Convert a JSON Schema ``response_format`` into OpenAI shape.

        Expected caller input: e.g. ``{"type": "json_schema", "json_schema": {...}}``
        or just the schema dict if the caller already opened the outer key.
        """
        # If the dict already has a "type" key that is "json_schema", assume it's
        # already in OpenAI format and return as-is.
        if response_format.get("type") == "json_schema":
            return response_format

        # Otherwise, wrap the schema.
        schema = response_format.get("json_schema", response_format)
        return {"type": "json_schema", "json_schema": schema}

    @staticmethod
    def _translate_tools(provider_tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Translate provider-agnostic tool dicts into OpenAI tool format.

        Each tool dict should have at least:
          - "name": str
          - "description": str
          - "parameters": dict (JSON Schema)
        """
        translated: list[dict[str, Any]] = []
        for t in provider_tools:
            translated.append(
                {
                    "type": "function",
                    "function": {
                        "name": t.get("name", ""),
                        "description": t.get("description", ""),
                        "parameters": t.get("parameters", {}),
                    },
                }
            )
        return translated

    # ------------------------------------------------------------------
    # Response parsing
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_completion_response(data: dict[str, Any]) -> CompletionResponse:
        """Parse the raw JSON from ``/chat/completions`` into ``CompletionResponse``."""
        if not isinstance(data, dict):
            raise ProviderResponseError("Provider response must be a JSON object.")
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise ProviderResponseError("Provider response is missing choices.")
        choice = choices[0]
        if not isinstance(choice, dict):
            raise ProviderResponseError("Provider response choice is malformed.")
        message = choice.get("message", {}) or {}
        if not isinstance(message, dict):
            raise ProviderResponseError("Provider response message is malformed.")

        content = message.get("content") or ""
        if not isinstance(content, str):
            raise ProviderResponseError("Provider response content is not text.")

        tool_calls_raw = message.get("tool_calls") or []
        tool_calls: list[ToolCall] | None = None
        if tool_calls_raw:
            if not isinstance(tool_calls_raw, list):
                raise ProviderResponseError("Provider tool_calls must be a list.")
            parsed: list[ToolCall] = []
            for tc in tool_calls_raw:
                if not isinstance(tc, dict):
                    raise ProviderResponseError("Provider tool call is malformed.")
                tc_function = tc.get("function") or {}
                if not isinstance(tc_function, dict):
                    raise ProviderResponseError("Provider tool call function is malformed.")
                tc_args = tc_function.get("arguments", "")
                if isinstance(tc_args, dict):
                    args = tc_args
                else:
                    try:
                        args = json.loads(tc_args) if tc_args else {}
                    except json.JSONDecodeError as exc:
                        raise ProviderResponseError(
                            "Provider tool call arguments are not valid JSON."
                        ) from exc
                if not isinstance(args, dict):
                    raise ProviderResponseError("Provider tool call arguments must be an object.")
                parsed.append(
                    ToolCall(
                        id=str(tc.get("id", "")),
                        name=str(tc_function.get("name", "")),
                        arguments=args,
                    )
                )
            tool_calls = parsed

        usage_data = data.get("usage") or {}
        usage: Usage | None = None
        if isinstance(usage_data, dict) and usage_data:
            usage = Usage(
                prompt_tokens=int(usage_data.get("prompt_tokens", 0) or 0),
                completion_tokens=int(usage_data.get("completion_tokens", 0) or 0),
                total_tokens=int(usage_data.get("total_tokens", 0) or 0),
                prompt_image_tokens=usage_data.get("prompt_image_tokens"),
                completion_image_tokens=usage_data.get("completion_image_tokens"),
            )

        return CompletionResponse(
            role="assistant",
            content=content,
            tool_calls=tool_calls,
            usage=usage,
            model=data.get("model"),
            finish_reason=choice.get("finish_reason"),
        )

    # ------------------------------------------------------------------
    # Response parsing for streaming
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_sse_chunk(event: dict[str, Any]) -> StreamingChunk | None:
        """Parse a single SSE event data line into a ``StreamingChunk``."""
        choices = event.get("choices", [])
        if not choices:
            return None

        choice = choices[0]
        delta = choice.get("delta", {}) or {}

        content = delta.get("content", "")
        role = delta.get("role", "assistant")

        # Tool calls in SSE.
        tool_calls_raw = delta.get("tool_calls", [])
        tc: ToolCall | None = None
        if tool_calls_raw:
            raw = tool_calls_raw[0]
            tc_id = raw.get("id", "")
            func = raw.get("function", {}) or {}
            tc_name = func.get("name", "")
            tc_args = func.get("arguments", "")
            if isinstance(tc_args, dict):
                args = tc_args
            else:
                try:
                    args = json.loads(tc_args) if tc_args else {}
                except json.JSONDecodeError as exc:
                    raise ProviderResponseError(
                        "Provider streamed tool call arguments are not valid JSON."
                    ) from exc
            tc = ToolCall(id=tc_id, name=tc_name, arguments=args)

        finished = choice.get("finish_reason") is not None
        usage_data = event.get("usage")
        usage = None
        if isinstance(usage_data, dict) and usage_data:
            usage = Usage(
                prompt_tokens=int(usage_data.get("prompt_tokens", 0) or 0),
                completion_tokens=int(usage_data.get("completion_tokens", 0) or 0),
                total_tokens=int(usage_data.get("total_tokens", 0) or 0),
                prompt_image_tokens=usage_data.get("prompt_image_tokens"),
                completion_image_tokens=usage_data.get("completion_image_tokens"),
            )

        return StreamingChunk(
            index=event.get("index", 0),
            delta=content,
            role=role,
            tool_call=tc,
            usage=usage,
            finished=finished,
        )


class _SSEStreamIterator:
    """Iterator that consumes an ``urllib`` HTTP response as SSE chunks."""

    def __init__(self, response: urllib.request.http.HTTPResponse, sleep_func: callable) -> None:
        self._response = response
        self._sleep = sleep_func
        self._buffer = ""
        self._eof = False
        self._chunks: list[StreamingChunk] = []
        self._pos = 0

        # Pre-buffer the SSE data on construction.
        try:
            raw = response.read().decode("utf-8", errors="replace")
        except (OSError, ValueError):
            raw = ""
        self._process_sse(raw)

    def _process_sse(self, raw: str) -> None:
        """Parse raw SSE text into ``StreamingChunk`` objects."""
        chunks: list[StreamingChunk] = self._chunks
        usage: Usage | None = None
        finished = any(chunk.finished for chunk in chunks)
        for line in raw.splitlines():
            line = line.strip()
            if not line.startswith("data:"):
                continue
            data = line[len("data:"):].strip()
            if not data:
                continue
            if data == "[DONE]":
                break
            try:
                event = json.loads(data)
            except json.JSONDecodeError:
                continue
            if not isinstance(event, dict):
                continue
            usage_data = event.get("usage")
            if isinstance(usage_data, dict) and usage_data:
                usage = Usage(
                    prompt_tokens=int(usage_data.get("prompt_tokens", 0) or 0),
                    completion_tokens=int(usage_data.get("completion_tokens", 0) or 0),
                    total_tokens=int(usage_data.get("total_tokens", 0) or 0),
                    prompt_image_tokens=usage_data.get("prompt_image_tokens"),
                    completion_image_tokens=usage_data.get("completion_image_tokens"),
                )
            chunk = OpenAICompatibleProvider._parse_sse_chunk(event)
            if chunk is not None:
                if chunk.finished:
                    finished = True
                    if usage is not None and chunk.usage is None:
                        chunk = replace(chunk, usage=usage)
                chunks.append(chunk)
        if usage is not None and chunks:
            last = chunks[-1]
            if last.usage is None and not last.finished:
                chunks[-1] = replace(last, usage=usage)
        if not finished:
            if chunks and usage is not None and chunks[-1].usage is None:
                chunks[-1] = replace(chunks[-1], usage=usage)
            chunks.append(
                StreamingChunk(
                    index=chunks[-1].index if chunks else 0,
                    delta="",
                    role="assistant",
                    usage=usage,
                    finished=True,
                )
            )

    def __iter__(self) -> _SSEStreamIterator:
        return self

    def __next__(self) -> StreamingChunk:
        if self._pos < len(self._chunks):
            chunk = self._chunks[self._pos]
            self._pos += 1
            return chunk
        raise StopIteration

    def __del__(self) -> None:
        """Ensure the response is closed when the iterator is garbage-collected."""
        try:
            self._response.close()
        except OSError:
            pass