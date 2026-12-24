import json
import logging
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from django.conf import settings

logger = logging.getLogger("metis.providers.openrouter")


class ModelProviderError(Exception):
    """Base exception for provider-neutral model calls."""


class ModelRateLimitError(ModelProviderError):
    """Raised when the upstream provider throttles requests."""


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class ModelResponse:
    provider: str
    model: str
    content: str | None
    tool_calls: list[ToolCall] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    finish_reason: str = "stop"
    raw_id: str = ""


class OpenRouterAdapter:
    """Provider-neutral adapter for OpenRouter's OpenAI-compatible API."""

    provider_name = "openrouter"

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        timeout_seconds: float = 60.0,
        max_retries: int = 2,
    ) -> None:
        self.api_key = api_key if api_key is not None else settings.OPENROUTER_API_KEY
        raw_base = (base_url or settings.OPENROUTER_BASE_URL).rstrip("/")
        # Accept both the OpenRouter origin and an explicit API/v1 base URL.
        parsed = urllib.parse.urlparse(raw_base)
        if parsed.path in ("", "/"):
            raw_base = f"{raw_base}/api/v1"
        self.base_url = raw_base
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries

        if not self.api_key:
            raise ModelProviderError(
                "OPENROUTER_API_KEY is not configured. Set it in your environment or .env file."
            )

    def complete(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        json_schema: dict[str, Any] | None = None,
        temperature: float = 0.1,
        max_tokens: int | None = None,
    ) -> ModelResponse:
        """Execute a chat completion request with bounded retries and normalized output."""
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
        }
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens

        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"

        if json_schema is not None:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "metis_structured_output",
                    "strict": True,
                    "schema": json_schema,
                },
            }

        raw_response = self._post_with_retries("/chat/completions", payload)
        return self._parse_response(model, raw_response)

    def _post_with_retries(self, endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
        url = f"{self.base_url}{endpoint}"
        body = json.dumps(payload).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "HTTP-Referer": settings.OPENROUTER_SITE_URL,
            "X-Title": settings.OPENROUTER_APP_NAME,
        }

        last_error: Exception | None = None

        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                error_body = exc.read().decode("utf-8", errors="replace")
                if exc.code == 429:
                    last_error = ModelRateLimitError(f"OpenRouter rate limit (429): {error_body}")
                elif exc.code >= 500:
                    last_error = ModelProviderError(
                        f"OpenRouter upstream error ({exc.code}): {error_body}"
                    )
                else:
                    # Non-retryable 4xx (e.g., invalid API key, unsupported model/schema)
                    raise ModelProviderError(
                        f"OpenRouter request failed ({exc.code}): {error_body}"
                    ) from exc
            except (urllib.error.URLError, TimeoutError) as exc:
                last_error = ModelProviderError(f"OpenRouter network/timeout error: {exc}")

            if attempt < self.max_retries:
                backoff = 1.5 * (2**attempt)
                logger.warning(
                    "Retrying OpenRouter request (attempt %s/%s) in %.1fs...",
                    attempt + 1,
                    self.max_retries,
                    backoff,
                )
                time.sleep(backoff)

        assert last_error is not None
        raise last_error

    def _parse_response(self, requested_model: str, data: dict[str, Any]) -> ModelResponse:
        choices = data.get("choices") or []
        if not choices:
            raise ModelProviderError("OpenRouter returned an empty choices list.")

        choice = choices[0]
        message = choice.get("message") or {}
        usage = data.get("usage") or {}

        parsed_tool_calls: list[ToolCall] = []
        for tc in message.get("tool_calls") or []:
            fn = tc.get("function") or {}
            raw_args = fn.get("arguments") or "{}"
            try:
                args_dict = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
            except json.JSONDecodeError as exc:
                raise ModelProviderError(
                    f"Model returned invalid JSON arguments for tool '{fn.get('name')}': {exc}"
                ) from exc

            parsed_tool_calls.append(
                ToolCall(
                    id=tc.get("id", ""),
                    name=fn.get("name", ""),
                    arguments=args_dict,
                )
            )

        return ModelResponse(
            provider=self.provider_name,
            model=data.get("model", requested_model),
            content=message.get("content"),
            tool_calls=parsed_tool_calls,
            prompt_tokens=int(usage.get("prompt_tokens", 0)),
            completion_tokens=int(usage.get("completion_tokens", 0)),
            total_tokens=int(usage.get("total_tokens", 0)),
            finish_reason=choice.get("finish_reason") or "stop",
            raw_id=data.get("id", ""),
        )



# ---------------------------------------------------------------------------
# Runtime Provider-contract wrapper
# ---------------------------------------------------------------------------


from dataclasses import dataclass as _dataclass

from .base import (
    CompletionRequest,
    CompletionResponse,
    ProviderCapabilities,
    ProviderCapability,
    ProviderCapabilityError,
    ProviderConfigurationError,
    ProviderInfo,
    ProviderRateLimitError,
    ProviderResponseError,
    ProviderRole,
    Usage,
)
from .base import ToolCall as _BaseToolCall


@_dataclass(frozen=True)
class OpenRouterProviderConfig:
    """Runtime-facing configuration for the OpenRouter provider adapter."""

    provider_id: ProviderRole = ProviderRole.OPENROUTER
    base_url: str = ""
    api_key_env: str = "OPENROUTER_API_KEY"
    default_model: str = "openrouter/auto"
    timeout_seconds: float = 60.0
    max_retries: int = 2


def _openrouter_default_model() -> str:
    import os

    return (
        os.environ.get("METIS_OPENROUTER_MODEL")
        or os.environ.get("METIS_DEFAULT_MODEL")
        or "openrouter/auto"
    )


def _serialize_tool_call(tool_call: Any) -> dict[str, Any]:
    if isinstance(tool_call, dict):
        if tool_call.get("type") == "function" and "function" in tool_call:
            return tool_call
        return {
            "id": tool_call.get("id", ""),
            "type": "function",
            "function": {
                "name": tool_call.get("name", ""),
                "arguments": json.dumps(tool_call.get("arguments", {}), default=str),
            },
        }
    return {
        "id": getattr(tool_call, "id", ""),
        "type": "function",
        "function": {
            "name": getattr(tool_call, "name", ""),
            "arguments": json.dumps(
                getattr(tool_call, "arguments", {}) or {}, default=str
            ),
        },
    }


def _serialize_message(message: Any) -> dict[str, Any]:
    if isinstance(message, dict):
        return dict(message)
    role = getattr(message, "role", None)
    if role is None:
        role = type(message).__name__.replace("Message", "").lower() or "user"
    content = getattr(message, "content", "")
    payload: dict[str, Any] = {"role": role, "content": content}
    tool_calls = getattr(message, "tool_calls", None)
    if role == "assistant" and tool_calls:
        if not content:
            payload["content"] = None
        payload["tool_calls"] = [_serialize_tool_call(tc) for tc in tool_calls]
    if role == "tool":
        tool_call_id = getattr(message, "tool_call_id", None)
        if tool_call_id:
            payload["tool_call_id"] = tool_call_id
        name = getattr(message, "name", None)
        if name:
            payload["name"] = name
    return payload


def _serialize_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    serialized: list[dict[str, Any]] = []
    for tool in tools:
        if isinstance(tool, dict) and tool.get("type") == "function" and "function" in tool:
            serialized.append(tool)
            continue
        if not isinstance(tool, dict):
            continue
        serialized.append(
            {
                "type": "function",
                "function": {
                    "name": tool.get("name", ""),
                    "description": tool.get("description", ""),
                    "parameters": tool.get("parameters", {}),
                },
            }
        )
    return serialized


class OpenRouterProvider:
    """Adapts :class:`OpenRouterAdapter` to the worker's Provider contract."""

    def __init__(
        self,
        config: OpenRouterProviderConfig | None = None,
        *,
        model: str | None = None,
        adapter: OpenRouterAdapter | None = None,
        secret_resolver=None,
    ) -> None:
        self._cfg = config or OpenRouterProviderConfig(
            base_url=(settings.OPENROUTER_BASE_URL or "").rstrip("/"),
            default_model=_openrouter_default_model(),
        )
        self._model = model or self._cfg.default_model
        if adapter is not None:
            self._adapter = adapter
        else:
            from .secrets import resolve_provider_secret

            resolved_key = None
            if secret_resolver is not None:
                resolved_key = secret_resolver(
                    ProviderRole.OPENROUTER.value, self._cfg.api_key_env
                )
            else:
                resolved_key = resolve_provider_secret(
                    ProviderRole.OPENROUTER.value, self._cfg.api_key_env
                )
            if not resolved_key:
                resolved_key = getattr(settings, "OPENROUTER_API_KEY", "") or None
            try:
                self._adapter = OpenRouterAdapter(
                    api_key=resolved_key,
                    base_url=self._cfg.base_url or None,
                    timeout_seconds=self._cfg.timeout_seconds,
                    max_retries=self._cfg.max_retries,
                )
            except ModelProviderError as exc:
                raise ProviderConfigurationError(
                    str(exc), missing=[self._cfg.api_key_env]
                ) from exc

    @property
    def config(self) -> OpenRouterProviderConfig:
        return self._cfg

    @property
    def model(self) -> str:
        return self._model

    @model.setter
    def model(self, value: str) -> None:
        self._model = value

    def discover(self) -> ProviderInfo:
        return ProviderInfo(
            provider_id=ProviderRole.OPENROUTER,
            model=self._model,
            capabilities=ProviderCapabilities(
                chat_completions=True,
                streaming=False,
                tool_calling=True,
                structured_output=True,
                function_calling=True,
                sse_streaming=False,
            ),
            name="OpenRouter",
        )

    def check_health(self) -> bool:
        try:
            request = urllib.request.Request(
                f"{self._adapter.base_url.rstrip('/')}/models",
                headers={
                    "Authorization": f"Bearer {self._adapter.api_key}",
                    "HTTP-Referer": settings.OPENROUTER_SITE_URL,
                    "X-Title": settings.OPENROUTER_APP_NAME,
                },
                method="GET",
            )
            with urllib.request.urlopen(
                request, timeout=min(self._adapter.timeout_seconds, 10.0)
            ) as response:
                return bool(getattr(response, "status", 200) < 500)
        except Exception:  # noqa: BLE001 - health check reports boolean
            return False

    def complete(self, request: CompletionRequest) -> CompletionResponse:
        json_schema = None
        response_format = getattr(request, "response_format", None)
        if isinstance(response_format, dict) and response_format:
            if response_format.get("type") == "json_schema":
                schema_block = response_format.get("json_schema") or {}
                json_schema = schema_block.get("schema")
            elif "schema" in response_format:
                json_schema = response_format

        temperature = request.temperature if request.temperature is not None else 0.1
        try:
            result = self._adapter.complete(
                model=request.model or self._model,
                messages=[_serialize_message(m) for m in request.messages],
                tools=_serialize_tools(list(request.tools)) if request.tools else None,
                json_schema=json_schema,
                temperature=temperature,
                max_tokens=request.max_tokens,
            )
        except ModelRateLimitError as exc:
            raise ProviderRateLimitError(str(exc)) from exc
        except ModelProviderError as exc:
            raise ProviderResponseError(str(exc)) from exc

        tool_calls = [
            _BaseToolCall(id=tc.id, name=tc.name, arguments=tc.arguments)
            for tc in result.tool_calls
        ]
        usage = Usage(
            prompt_tokens=result.prompt_tokens,
            completion_tokens=result.completion_tokens,
            total_tokens=result.total_tokens,
        )
        return CompletionResponse(
            role="assistant",
            content=result.content or "",
            tool_calls=tool_calls,
            usage=usage,
            model=result.model or request.model or self._model,
            finish_reason=result.finish_reason or "stop",
        )

    def complete_stream(self, request: CompletionRequest):
        raise ProviderCapabilityError(
            "OpenRouter streaming is not implemented by this adapter.",
            ProviderCapability.STREAMING,
        )
