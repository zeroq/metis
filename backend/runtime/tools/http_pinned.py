"""Pinned HTTP(S) connections and bounded response reads for controlled clients.

Connections resolve once through the egress policy and then connect to the
validated IP while preserving the Host header and TLS SNI, preventing DNS
rebinding between validation and connect (#49/#70).
"""

from __future__ import annotations

import http.client
import re
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass


class PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port, *, connect_host, timeout):
        super().__init__(host, port, timeout=timeout)
        self._connect_host = connect_host

    def connect(self):
        self.sock = socket.create_connection(
            (self._connect_host, self.port),
            self.timeout,
            self.source_address,
        )


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, *, connect_host, timeout):
        super().__init__(
            host, port, timeout=timeout, context=ssl.create_default_context()
        )
        self._connect_host = connect_host

    def connect(self):
        sock = socket.create_connection(
            (self._connect_host, self.port),
            self.timeout,
            self.source_address,
        )
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def pinned_connection(scheme: str, host: str, port: int, *, connect_host: str, timeout):
    connection_cls = (
        PinnedHTTPSConnection if scheme == "https" else PinnedHTTPConnection
    )
    return connection_cls(host, port, connect_host=connect_host, timeout=timeout)


def read_prefix(response: http.client.HTTPResponse, limit: int) -> tuple[bytes, bool]:
    """Read at most ``limit`` bytes and report whether more data was available."""
    chunks: list[bytes] = []
    total = 0
    truncated = False
    while True:
        chunk = response.read(65536)
        if not chunk:
            break
        if total + len(chunk) > limit:
            chunks.append(chunk[: max(limit - total, 0)])
            truncated = True
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks), truncated


@dataclass(frozen=True)
class BoundedResponseRead:
    """Result of a bounded, streaming-aware HTTP response body read."""

    body: bytes
    size_truncated: bool
    bytes_received: int
    complete: bool
    expected_length: int | None = None
    incomplete_reason: str = ""
    read_error: str = ""


def validate_content_length(
    response_headers: list[tuple[str, str]] | tuple[tuple[str, str], ...] | None,
) -> tuple[int | None, str]:
    """Validate HTTP response framing headers and return expected length.

    Returns ``(expected_length, error)`` where ``error`` is non-empty for
    malformed, conflicting, or ambiguous framing. Chunked responses have no
    declared length; a response with both Transfer-Encoding: chunked and
    Content-Length is treated as ambiguous framing (#84).
    """
    transfer_encoding = ""
    content_lengths: list[str] = []
    for raw_key, raw_value in response_headers or ():
        key = str(raw_key or "").strip().lower()
        value = str(raw_value if raw_value is not None else "").strip()
        if key == "transfer-encoding":
            transfer_encoding = (
                f"{transfer_encoding}, {value}" if transfer_encoding else value
            )
        elif key == "content-length":
            content_lengths.append(value)
    chunked = "chunked" in transfer_encoding.lower()
    if chunked:
        if content_lengths:
            return None, "ambiguous framing: both Transfer-Encoding and Content-Length"
        return None, ""
    if not content_lengths:
        return None, ""
    parsed: list[int] = []
    for raw in content_lengths:
        for part in [item.strip() for item in raw.split(",") if item.strip()]:
            if not re.fullmatch(r"[0-9]{1,15}", part):
                return None, f"malformed Content-Length header: {raw[:100]!r}"
            parsed.append(int(part))
    if not parsed:
        return None, "malformed Content-Length header: empty value"
    if len(set(parsed)) > 1:
        joined = ", ".join(str(value) for value in parsed[:8])
        return None, f"conflicting Content-Length headers: {joined}"
    return parsed[0], ""


def read_response_bounded(
    response: http.client.HTTPResponse,
    limit: int,
    *,
    response_headers: list[tuple[str, str]] | None = None,
    on_chunk: Callable[[bytes], None] | None = None,
    stream_all: bool = False,
) -> BoundedResponseRead:
    """Read a response body with explicit incomplete-capture diagnostics (#84).

    The captured body is bounded to ``limit`` bytes. When ``stream_all`` is
    true the full upstream response is still consumed (and forwarded through
    ``on_chunk``) while only the bounded prefix is retained; otherwise reading
    stops once the capture limit is exceeded. Malformed framing, incomplete
    reads, premature EOF, and mid-body socket errors are preserved as explicit
    metadata instead of being mistaken for a complete response.
    """
    limit = max(0, int(limit))
    headers = (
        list(response_headers)
        if response_headers is not None
        else list(response.getheaders() or [])
    )
    expected_length, framing_error = validate_content_length(headers)
    body = bytearray()
    bytes_received = 0
    size_truncated = False
    incomplete_reason = "malformed_content_length" if framing_error else ""
    read_error = framing_error

    def consume(chunk: bytes) -> bool:
        nonlocal bytes_received, size_truncated
        if not chunk:
            return True
        bytes_received += len(chunk)
        if on_chunk is not None:
            on_chunk(chunk)
        if len(body) < limit:
            take = min(limit - len(body), len(chunk))
            body.extend(chunk[:take])
            if take < len(chunk):
                size_truncated = True
        else:
            size_truncated = True
        return stream_all or not size_truncated

    while True:
        try:
            chunk = response.read(65536)
        except http.client.IncompleteRead as exc:
            partial = bytes(exc.partial or b"")
            if partial:
                consume(partial)
                if not stream_all and size_truncated:
                    break
            if not incomplete_reason:
                incomplete_reason = "incomplete_read"
            detail = (
                f"IncompleteRead: expected {exc.expected} bytes, "
                f"received {len(partial)} in final chunk"
            )
            read_error = f"{read_error}; {detail}" if read_error else detail
            break
        except (OSError, http.client.HTTPException) as exc:
            if bytes_received > 0 or body:
                if not incomplete_reason:
                    incomplete_reason = "incomplete_read"
                detail = f"{type(exc).__name__}: {exc}"
                read_error = f"{read_error}; {detail}" if read_error else detail
                break
            raise
        if not chunk:
            break
        if not consume(chunk):
            break

    if (
        not incomplete_reason
        and expected_length is not None
        and not (size_truncated and not stream_all)
        and bytes_received < expected_length
    ):
        incomplete_reason = "incomplete_read"
        detail = (
            f"Content-Length mismatch: expected {expected_length} bytes, "
            f"received {bytes_received}"
        )
        read_error = f"{read_error}; {detail}" if read_error else detail

    if not incomplete_reason and size_truncated:
        # Caller (capture_exchange) records size_limit as the truncation reason.
        pass
    return BoundedResponseRead(
        body=bytes(body),
        size_truncated=size_truncated,
        bytes_received=bytes_received,
        complete=not incomplete_reason and not size_truncated,
        expected_length=expected_length,
        incomplete_reason=incomplete_reason,
        read_error=read_error,
    )
