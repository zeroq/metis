"""Provider-neutral model adapter contract.

Defines the shared data model, message types, tool calling contract,
streaming contract, usage metadata, capability discovery, and exceptions
that all model providers must implement. No provider-specific code lives
here; this is the abstraction layer that concrete adapters satisfy.

See AGENTS.md §4.2 (provider independence) and §7.1–7.3 (endpoint/finding/
evidence model).
"""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol

#
# --- ProviderRole Enum ---
#


class ProviderRole(Enum):
    """Role identifying the model provider."""

    OPENAI_COMPATIBLE = "openai_compatible"
    OPENROUTER = "openrouter"
    ANTHROPIC = "anthropic"
    GOOGLE = "google"
    COHERE = "cohere"
    TOGETHER = "together"


#
# --- ProviderCapability Enum ---
#


class ProviderCapability(Enum):
    """Capabilities a provider may or may not support."""

    CHAT_COMPLETIONS = "chat_completions"
    STREAMING = "streaming"
    TOOL_CALLING = "tool_calling"
    STRUCTURED_OUTPUT = "structured_output"
    FUNCTION_CALLING = "function_calling"
    SSE_STREAMING = "sse_streaming"


#
# --- ProviderCapabilities dataclass ---
#


@dataclass(frozen=True)
class ProviderCapabilities:
    """Set of capabilities supported by a provider implementation."""

    chat_completions: bool = True
    streaming: bool = False
    tool_calling: bool = False
    structured_output: bool = False
    function_calling: bool = False
    sse_streaming: bool = False

    def includes(self, cap: ProviderCapability) -> bool:
        return getattr(self, cap.value, False)


#
# --- ProviderConfig dataclass ---
#


@dataclass(frozen=True)
class ProviderConfig:
    """Configuration for a provider instance.

    This is the only place provider-specific knobs live.  Everything else
    (model IDs, API keys, base URLs) is expressed through this struct so
    that the rest of the contract stays provider-agnostic.
    """

    provider_id: ProviderRole
    # Provider-specific extra fields may be stored here; concrete adapters
    # interpret them according to their protocol.
    extra: dict[str, Any] = field(default_factory=dict)


#
# --- ProviderInfo dataclass ---
#


@dataclass(frozen=True)
class ProviderInfo:
    """Metadata about a provider instance, returned by discover()."""

    provider_id: ProviderRole
    model: str
    capabilities: ProviderCapabilities
    # Human-readable name for display purposes.
    name: str | None = None


#
# --- Message types ---
#


@dataclass(frozen=True)
class SystemMessage:
    """A system prompt message."""

    content: str

    @property
    def role(self) -> str:
        return "system"


@dataclass(frozen=True)
class UserMessage:
    """A user-supplied message (query, question, or prompt)."""

    content: str

    @property
    def role(self) -> str:
        return "user"


@dataclass(frozen=True)
class AssistantMessage:
    """An assistant reply or intermediate thinking step."""

    content: str
    tool_calls: list[ToolCall] | None = None

    @property
    def role(self) -> str:
        return "assistant"


@dataclass(frozen=True)
class ToolMessage:
    """A message from a tool call result, fed back into the conversation."""

    name: str
    """Name of the tool that produced the result."""

    content: str
    """Stringified result of the tool execution."""

    tool_call_id: str | None = None
    """Identifier of the tool call this message responds to, if any."""

    role: str = "tool"
    """Typically "tool", but the schema keeps it explicit."""


@dataclass(frozen=True)
class ToolCall:
    """A request to invoke a tool/function, expressed in a provider-agnostic way."""

    id: str
    """Unique identifier for this tool call within a single completion request."""

    name: str
    """Name of the tool/function to call."""

    arguments: dict[str, Any]
    """JSON-serialisable argument mapping."""


@dataclass(frozen=True)
class ToolResponse:
    """Result of a tool call, to be fed back as a tool message."""

    tool_call_id: str
    """Matching id from the original ToolCall."""

    content: str
    """Stringified result of the tool execution."""


#
# --- Completion request/response contract ---
#


@dataclass(frozen=True)
class CompletionRequest:
    """Request sent to a model provider to generate a completion."""

    model: str
    """Provider-specific model identifier (e.g. "gpt-4o", "claude-3-opus-20240229")."""

    role: ProviderRole
    """Provider role identifying which API contract to use."""

    messages: list[
        SystemMessage | UserMessage | AssistantMessage | ToolMessage
    ]
    """Conversation history (most recent last)."""

    temperature: float | None = None
    """Sampling temperature (provider-specific range)."""

    top_p: float | None = None
    """Nucleus sampling parameter."""

    stream: bool = False
    """Whether to request a streaming response."""

    # Provider-agnostic tool calling support.
    tools: list[dict[str, Any]] = field(default_factory=list)
    """Provider-native tool definitions (each provider maps these internally)."""

    tool_choice: str | dict[str, Any] | None = None
    """How tools should be selected: "auto", "none", or a dict {"name": "..."}."""

    # Structured output / JSON Schema support.
    response_format: dict[str, Any] | None = None
    """Provider-specific structured-output configuration (e.g. {"type": "json_schema", ...})."""

    # Per-request overrides.
    max_tokens: int | None = None
    """Maximum tokens to generate (provider-specific cap)."""

    stop: list[str] | None = None
    """Stop sequences (provider-specific)."""

    # Timestamp so the provider can log when the request was generated.
    created_at: float | None = None
    """Unix epoch seconds at request creation time."""


@dataclass(frozen=True)
class CompletionResponse:
    """Response received from a model provider."""

    role: str = "assistant"
    """Typically "assistant"."""

    content: str = ""
    """Text completion (may be empty if tool calls or structured output)."""

    tool_calls: list[ToolCall] | None = None
    """Tool calls generated by the model, if any."""

    usage: Usage | None = None
    """Token usage metadata (prompt/completion/output)."""

    model: str | None = None
    """Model identifier from the response (may differ from request)."""

    finish_reason: str | None = None
    """Why the model stopped (e.g. "stop", "length", "tool_calls", "content_filter")."""

    created_at: float | None = None
    """Unix epoch seconds at response receipt time."""


@dataclass(frozen=True)
class Usage:
    """Token usage metadata from a model response."""

    prompt_tokens: int
    """Number of tokens in the prompt / conversation sent to the model."""

    completion_tokens: int
    """Number of tokens generated in the completion."""

    total_tokens: int
    """Sum of prompt + completion tokens."""

    # Tokens billed / observed per modality, if the provider reports them.
    prompt_image_tokens: int | None = None
    completion_image_tokens: int | None = None


#
# --- Streaming contract ---
#


class StreamingPattern(Enum):
    """How a provider delivers streaming responses."""

    NONE = "none"
    """No streaming; full response returned atomically."""

    SSE = "sse"
    """Server-Sent Events (one data frame per chunk)."""

    JSON_LINES = "json_lines"
    """One JSON object per line (e.g. some providers' streaming format)."""


@dataclass(frozen=True)
class StreamingChunk:
    """One chunk of a streaming response.

    All concrete adapters must produce chunks compatible with this shape,
    possibly translating their native format.
    """

    index: int
    """Chunk index for multimodal or parallel requests."""

    delta: str = ""
    """Incremental text token (may be empty for tool-call-only chunks)."""

    role: str = "assistant"
    """Role of the delta (usually "assistant")."""

    tool_call: ToolCall | None = None
    """Tool call embedded in this chunk, if any."""

    usage: Usage | None = None
    """Cumulative usage up to and including this chunk (may be None)."""

    finished: bool = False
    """True if this is the final chunk; indicates completion."""


#
# --- Provider capability discovery ---
#


class Provider(Protocol):
    """Minimal protocol that every concrete provider adapter must satisfy.

    This is both a type hint and a runtime check target: ``isinstance(adapter, Provider)``
    should hold for any valid adapter instance.
    """

    @property
    @abc.abstractmethod
    def config(self) -> ProviderConfig:
        """Provider configuration (id, model, endpoint, credentials)."""

    @abc.abstractmethod
    def complete(self, request: CompletionRequest) -> CompletionResponse:
        """Send a completion request and return a full response.

        This is the non-streaming entry point.  Implementations may internally
        stream and aggregate, but the public contract returns a single
        ``CompletionResponse``.
        """

    @abc.abstractmethod
    def complete_stream(
        self, request: CompletionRequest,
    ) -> StreamingIterator:
        """Send a completion request and return a streaming iterator.

        Returns an object conforming to the ``StreamingIterator`` protocol
        that yields ``StreamingChunk`` instances.
        """

    @abc.abstractmethod
    def discover(self) -> ProviderInfo:
        """Probe the provider and return ``ProviderInfo``."""

    @abc.abstractmethod
    def check_health(self) -> bool:
        """Return True if the provider endpoint is reachable."""


@dataclass(frozen=True)
class StreamingIterator:
    """Minimal iterable over ``StreamingChunk`` instances.

    Concrete providers return objects that satisfy this protocol (have
    ``__iter__`` and ``__next__``), allowing the runtime to consume
    streaming responses without knowing the provider's internal format.
    """

    def __iter__(self) -> StreamingIterator:
        return self

    @abc.abstractmethod
    def __next__(self) -> StreamingChunk:
        """Return the next ``StreamingChunk``, raising ``StopIteration`` when done."""


#
# --- Custom exceptions ---
#


class ProviderError(Exception):
    """Base class for all provider-specific errors.

    Subclasses catch distinct failure modes so the runtime can apply
    appropriate retry/backoff strategies.
    """

    def __init__(self, message: str = "") -> None:
        self._message = message
        super().__init__(message)

    def __str__(self) -> str:
        return self._message

    def __repr__(self) -> str:
        cls = type(self).__name__
        # Never include secret values in repr.
        return f"{cls}()"


class ProviderConfigurationError(ProviderError):
    """Raised when provider configuration is incomplete or invalid."""

    def __init__(
        self,
        message: str,
        *,
        missing: list[str] | None = None,
    ) -> None:
        self._message = message
        self.missing = missing or []


class ProviderCapabilityError(ProviderError):
    """Raised when a requested capability is not available from the provider."""

    def __init__(self, message: str, capability: ProviderCapability) -> None:
        self._message = message
        self.capability = capability


class ProviderTimeoutError(ProviderError):
    """Raised when a provider request exceeds the configured timeout."""

    def __init__(self, message: str = "Provider request timed out") -> None:
        self._message = message


class ProviderRateLimitError(ProviderError):
    """Raised when the provider rate limit is hit.

    Subclasses may include a ``retry_after`` attribute (float, seconds)
    when the provider returned a ``Retry-After`` header or field.
    """

    def __init__(
        self,
        message: str = "Provider rate limit exceeded",
        retry_after: float | None = None,
    ) -> None:
        self._message = message
        self.retry_after = retry_after


class ProviderResponseError(ProviderError):
    """Raised when the provider returns a non-success status or body.

    Contains the provider's error information for debugging, but never
    includes raw secret values.
    """

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        request_id: str | None = None,
        code: str | None = None,
    ) -> None:
        self._message = message
        self.status_code = status_code
        self.request_id = request_id
        self.code = code


def resolve_secret(
    name: str,
    env_aliases: list[str] | None = None,
) -> str | None:
    """Resolve a secret value from environment variables.

    Supports an ordered list of ``env_aliases``; the first one found wins.
    Returns ``None`` if no alias is set.  This function never returns the
    secret value itself in error messages or logs.

    This is the default resolver for ``METIS_PROVIDER`` / ``OPENAI_API_KEY``
    style env vars.  Secret-manager integrations (AWS Secrets Manager, GCP
    Secret Manager, etc.) can implement the same protocol and register
    themselves via the provider registry.

    Args:
        name: The primary environment variable name to look up.
        env_aliases: Ordered list of alternative env var names to try.

    Returns:
        The secret value if found, or ``None`` if none of the env vars are set.
    """
    import os as _os

    # Try the primary name first.
    value = _os.environ.get(name)
    if value:
        return value

    # Try aliases in order.
    if env_aliases:
        for alias in env_aliases:
            value = _os.environ.get(alias)
            if value:
                return value

    return None


#
# Helper: mask a secret value for safe logging/debugging.
#


def mask_secret(value: str | None) -> str | None:
    """Mask a secret value for safe handling.

    Returns a masked representation that never reveals the actual secret.
    Returns ``"<redacted>"`` if a value is present, or ``None`` if ``None``.
    """
    if value is None:
        return None
    return "<redacted>"