"""Minimal provider-independent MCP client adapters (JSON-RPC 2.0).

Only the operations METIS needs are implemented: initialize, the initialized
notification, and tools/call. The transport endpoint and allowed tool names are
always sourced from the trusted Git manifest, never from model output.
"""

import http.client
import json
import os
import select
import socket
import subprocess
import tempfile
import time
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse, urlunsplit

from .exceptions import McpProtocolError, ToolExecutionError, ToolTimeoutError
from .network_policy import (
    EgressBlocked,
    EgressPolicy,
    max_redirect_hops,
)

DEFAULT_PROTOCOL_VERSION = "2024-11-05"
_CLIENT_INFO = {"name": "metis-runtime", "version": "0.1.0"}


@dataclass(frozen=True)
class McpToolResult:
    text: str
    is_error: bool
    raw: dict
    truncated: bool = False


def _extract_result_text(result: dict) -> str:
    content = result.get("content")
    if isinstance(content, list):
        texts = [
            item.get("text", "")
            for item in content
            if isinstance(item, dict) and item.get("type") == "text"
        ]
        if texts:
            return "\n".join(texts)
    return json.dumps(result, ensure_ascii=False)


def _result_from_response(message: dict, method: str) -> dict:
    if "error" in message:
        error = message["error"]
        message_text = error.get("message") if isinstance(error, dict) else str(error)
        raise McpProtocolError(f"MCP {method} failed: {message_text}")

    result = message.get("result")
    if not isinstance(result, dict):
        raise McpProtocolError(f"MCP {method} returned no result object.")
    return result


class McpStdioClient:
    """Speaks newline-delimited JSON-RPC over a child process's stdio."""

    def __init__(
        self,
        *,
        command: list[str],
        env: dict[str, str],
        timeout_seconds: int,
        max_output_bytes: int,
        protocol_version: str = DEFAULT_PROTOCOL_VERSION,
    ) -> None:
        self.command = command
        self.env = env
        self.timeout_seconds = timeout_seconds
        self.max_output_bytes = max_output_bytes
        self.protocol_version = protocol_version
        self._next_id = 1
        self._process: subprocess.Popen | None = None
        self._read_buffer = b""

    def _write(self, payload: dict) -> None:
        assert self._process is not None and self._process.stdin is not None
        data = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        self._process.stdin.write(data)
        self._process.stdin.flush()

    def _read_response(self, request_id: int, deadline: float) -> dict:
        assert self._process is not None and self._process.stdout is not None
        fd = self._process.stdout.fileno()
        while True:
            while b"\n" in self._read_buffer:
                raw_line, self._read_buffer = self._read_buffer.split(b"\n", 1)
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise McpProtocolError("MCP server returned invalid JSON.") from exc
                if not isinstance(message, dict):
                    continue
                if message.get("id") != request_id:
                    # Server-initiated notifications or unrelated traffic.
                    continue
                return message

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ToolTimeoutError(
                    f"MCP server did not respond within {self.timeout_seconds}s."
                )

            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                raise ToolTimeoutError(
                    f"MCP server did not respond within {self.timeout_seconds}s."
                )

            chunk = os.read(fd, 65536)
            if chunk == b"":
                raise McpProtocolError("MCP server closed stdout before responding.")
            self._read_buffer += chunk

    def _request(self, method: str, params: dict, deadline: float) -> dict:
        request_id = self._next_id
        self._next_id += 1
        self._write(
            {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
        )
        return self._read_response(request_id, deadline)

    def _notify(self, method: str, params: dict) -> None:
        self._write({"jsonrpc": "2.0", "method": method, "params": params})

    def call_tool(self, tool_name: str, arguments: dict) -> McpToolResult:
        deadline = time.monotonic() + self.timeout_seconds
        with tempfile.TemporaryFile() as stderr_file:
            try:
                self._process = subprocess.Popen(
                    self.command,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=stderr_file,
                    env=self.env,
                    bufsize=0,
                    shell=False,
                )
                self._read_buffer = b""

                self._request(
                    "initialize",
                    {
                        "protocolVersion": self.protocol_version,
                        "capabilities": {},
                        "clientInfo": _CLIENT_INFO,
                    },
                    deadline,
                )
                self._notify("notifications/initialized", {})

                message = self._request(
                    "tools/call",
                    {"name": tool_name, "arguments": arguments},
                    deadline,
                )
                result = _result_from_response(message, "tools/call")
            finally:
                self._shutdown()

        text = _extract_result_text(result)
        encoded = text.encode("utf-8")
        truncated = len(encoded) > self.max_output_bytes
        if truncated:
            text = encoded[: self.max_output_bytes].decode("utf-8", errors="replace")

        return McpToolResult(
            text=text, is_error=bool(result.get("isError")), raw=result, truncated=truncated
        )

    def _shutdown(self) -> None:
        process = self._process
        if process is not None:
            try:
                if process.stdin is not None:
                    process.stdin.close()
            except OSError:
                pass
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)
            if process.stdout is not None:
                process.stdout.close()
        self._process = None


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection whose socket connects to a prevalidated IP address."""

    def __init__(self, host, port, *, connect_host, timeout):
        super().__init__(host, port, timeout=timeout)
        self._connect_host = connect_host

    def connect(self):
        self.sock = socket.create_connection(
            (self._connect_host, self.port),
            self.timeout,
            self.source_address,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned to an IP while preserving Host/SNI validation."""

    def __init__(self, host, port, *, connect_host, timeout):
        super().__init__(host, port, timeout=timeout)
        self._connect_host = connect_host

    def connect(self):
        sock = socket.create_connection(
            (self._connect_host, self.port),
            self.timeout,
            self.source_address,
        )
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class McpHttpClient:
    """Speaks Streamable HTTP JSON-RPC, including single-event SSE responses.

    Redirects are handled explicitly (never automatically) so every hop is
    revalidated against engagement scope and DNS safety before connection, and
    each validated request connects to the approved IP to prevent DNS rebinding.
    """

    def __init__(
        self,
        *,
        url: str,
        timeout_seconds: int,
        max_output_bytes: int,
        protocol_version: str = DEFAULT_PROTOCOL_VERSION,
        egress_policy: EgressPolicy | None = None,
        max_redirects: int | None = None,
    ) -> None:
        if not url.startswith(("http://", "https://")):
            raise ToolExecutionError("MCP HTTP endpoint must be an http(s) URL.")
        self.url = url
        self.timeout_seconds = timeout_seconds
        self.max_output_bytes = max_output_bytes
        self.protocol_version = protocol_version
        self.egress_policy = egress_policy
        self.max_redirects = (
            max(0, int(max_redirects))
            if max_redirects is not None
            else max_redirect_hops()
        )
        self._next_id = 1
        self._session_id: str | None = None
        self._session_origin: tuple[str, str, int] | None = None

    @staticmethod
    def _origin(url: str) -> tuple[str, str, int]:
        parsed = urlparse(url)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        return (
            (parsed.scheme or "").lower(),
            (parsed.hostname or "").lower(),
            port,
        )

    def _decode_body(self, content_type: str, body: bytes) -> dict:
        text = body.decode("utf-8", errors="replace")
        if "text/event-stream" in content_type.lower():
            data_lines = [
                line[5:].strip()
                for line in text.splitlines()
                if line.startswith("data:")
            ]
            if not data_lines:
                raise McpProtocolError("MCP server returned an empty SSE response.")
            text = "\n".join(data_lines)

        try:
            message = json.loads(text)
        except json.JSONDecodeError as exc:
            raise McpProtocolError("MCP server returned invalid JSON.") from exc
        if not isinstance(message, dict):
            raise McpProtocolError("MCP server returned a non-object response.")
        return message

    def _validate_request_target(
        self, url: str, *, stage: str, hop: int | None
    ) -> str | None:
        """Validate URL scope/DNS and return the pinned IP (or None)."""
        if self.egress_policy is None:
            return None
        decision = self.egress_policy.evaluate_target(url, stage=stage, hop=hop)
        if not decision.allowed:
            if stage == "redirect":
                raise EgressBlocked(
                    f"Redirect blocked at hop {hop} for host "
                    f"'{decision.attempted_host}': {decision.reason}",
                    decision=decision,
                )
            raise EgressBlocked(
                f"Scope check failed for target host '{decision.attempted_host}': "
                f"{decision.reason}",
                decision=decision,
            )
        if decision.target_kind == "ip" and decision.attempted_ip:
            return decision.attempted_ip
        if decision.resolved_addresses:
            return decision.resolved_addresses[0]
        return None

    def _send(
        self,
        url: str,
        payload: dict,
        *,
        pinned_ip: str | None,
    ) -> tuple[int, dict[str, str], bytes]:
        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        host = parsed.hostname
        if scheme not in ("http", "https") or not host:
            raise ToolExecutionError("MCP HTTP endpoint must be an http(s) URL.")
        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError as exc:
            raise ToolExecutionError("MCP HTTP endpoint has an invalid port.") from exc
        path = urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        ascii_host = host.encode("idna").decode("ascii") if not _is_ascii(host) else host

        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": self.protocol_version,
        }
        if self._session_id and (
            self._session_origin is None
            or self._session_origin == self._origin(url)
        ):
            headers["Mcp-Session-Id"] = self._session_id

        body = json.dumps(payload).encode("utf-8")
        connect_host = pinned_ip or ascii_host
        connection = (
            _PinnedHTTPSConnection(
                ascii_host,
                port,
                connect_host=connect_host,
                timeout=self.timeout_seconds,
            )
            if scheme == "https"
            else _PinnedHTTPConnection(
                ascii_host,
                port,
                connect_host=connect_host,
                timeout=self.timeout_seconds,
            )
        )
        try:
            connection.request("POST", path, body=body, headers=headers)
            response = connection.getresponse()
            response_body = response.read(self.max_output_bytes + 1)
            response_headers = {
                key.lower(): value for key, value in response.getheaders()
            }
            return response.status, response_headers, response_body
        except (OSError, http.client.HTTPException) as exc:
            raise ToolExecutionError(f"MCP HTTP transport failed: {exc}") from exc
        finally:
            connection.close()

    def _blocked_redirect(self, target: str, reason: str, hop: int):
        if self.egress_policy is not None:
            decision = self.egress_policy.record_redirect_block(
                target=target, reason=reason, hop=hop
            )
        else:
            decision = None
        return EgressBlocked(
            f"Redirect blocked at hop {hop}: {reason}", decision=decision
        )

    def _request_following_redirects(
        self, payload: dict
    ) -> tuple[int, dict[str, str], bytes, str]:
        url = self.url
        hop = 0
        while True:
            stage = "request" if hop == 0 else "redirect"
            pinned_ip = self._validate_request_target(
                url, stage=stage, hop=hop if hop > 0 else None
            )
            status, headers, body = self._send(
                url, payload, pinned_ip=pinned_ip
            )
            location = headers.get("location")
            if status in (301, 302, 303, 307, 308) and location:
                next_url = urljoin(url, location)
                next_parsed = urlparse(next_url)
                if (
                    (next_parsed.scheme or "").lower() not in ("http", "https")
                    or not next_parsed.hostname
                ):
                    raise self._blocked_redirect(
                        next_url,
                        "Redirect target is not an http(s) URL.",
                        hop + 1,
                    )
                if hop >= self.max_redirects:
                    raise self._blocked_redirect(
                        next_url,
                        f"Redirect hop limit exceeded (max {self.max_redirects}).",
                        hop + 1,
                    )
                hop += 1
                url = next_url
                continue
            return status, headers, body, url

    def _post(self, payload: dict) -> dict:
        status, headers, body, final_url = self._request_following_redirects(
            payload
        )
        session_id = headers.get("mcp-session-id")
        if session_id:
            self._session_id = session_id
            self._session_origin = self._origin(final_url)
        if status >= 400:
            text = body.decode("utf-8", errors="replace")
            raise McpProtocolError(
                f"MCP HTTP request failed with status {status}: {text[:500]}"
            )
        return self._decode_body(headers.get("content-type", ""), body)

    def _notify(self, method: str, params: dict) -> None:
        # Notifications have no id; servers commonly acknowledge with 202.
        try:
            self._post({"jsonrpc": "2.0", "method": method, "params": params})
        except McpProtocolError as exc:
            # A 202 empty body is normal; only surface real protocol errors.
            if "invalid JSON" not in str(exc):
                raise

    def call_tool(self, tool_name: str, arguments: dict) -> McpToolResult:
        request_id = self._next_id
        self._next_id += 1
        init_message = self._post(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "initialize",
                "params": {
                    "protocolVersion": self.protocol_version,
                    "capabilities": {},
                    "clientInfo": _CLIENT_INFO,
                },
            }
        )
        _result_from_response(init_message, "initialize")
        self._notify("notifications/initialized", {})

        request_id = self._next_id
        self._next_id += 1
        message = self._post(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            }
        )
        result = _result_from_response(message, "tools/call")
        text = _extract_result_text(result)
        encoded = text.encode("utf-8")
        truncated = len(encoded) > self.max_output_bytes
        if truncated:
            text = encoded[: self.max_output_bytes].decode("utf-8", errors="replace")
        return McpToolResult(
            text=text, is_error=bool(result.get("isError")), raw=result, truncated=truncated
        )


def _is_ascii(value: str) -> bool:
    try:
        value.encode("ascii")
        return True
    except UnicodeEncodeError:
        return False


def call_mcp_tool(
    *,
    kind: str,
    execution_cfg: dict,
    tool_name: str,
    arguments: dict,
    env: dict[str, str],
    timeout_seconds: int,
    max_output_bytes: int,
    protocol_version: str | None = None,
    egress_policy: EgressPolicy | None = None,
) -> McpToolResult:
    """Dispatch to the correct MCP transport using trusted manifest config."""
    if kind == "mcp_stdio":
        client = McpStdioClient(
            command=list(execution_cfg["command"]),
            env=env,
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
            protocol_version=protocol_version or DEFAULT_PROTOCOL_VERSION,
        )
        return client.call_tool(tool_name, arguments)

    if kind == "mcp_http":
        client = McpHttpClient(
            url=execution_cfg["url"],
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
            protocol_version=protocol_version or DEFAULT_PROTOCOL_VERSION,
            egress_policy=egress_policy,
        )
        return client.call_tool(tool_name, arguments)

    raise ToolExecutionError(f"Unsupported MCP transport '{kind}'.")
