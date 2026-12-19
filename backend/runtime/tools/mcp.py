"""Minimal provider-independent MCP client adapters (JSON-RPC 2.0).

Only the operations METIS needs are implemented: initialize, the initialized
notification, and tools/call. The transport endpoint and allowed tool names are
always sourced from the trusted Git manifest, never from model output.
"""

import json
import os
import select
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

from .exceptions import McpProtocolError, ToolExecutionError, ToolTimeoutError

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


class McpHttpClient:
    """Speaks Streamable HTTP JSON-RPC, including single-event SSE responses."""

    def __init__(
        self,
        *,
        url: str,
        timeout_seconds: int,
        max_output_bytes: int,
        protocol_version: str = DEFAULT_PROTOCOL_VERSION,
    ) -> None:
        if not url.startswith(("http://", "https://")):
            raise ToolExecutionError("MCP HTTP endpoint must be an http(s) URL.")
        self.url = url
        self.timeout_seconds = timeout_seconds
        self.max_output_bytes = max_output_bytes
        self.protocol_version = protocol_version
        self._next_id = 1
        self._session_id: str | None = None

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

    def _post(self, payload: dict) -> dict:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": self.protocol_version,
        }
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id

        request = urllib.request.Request(
            self.url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                body = response.read(self.max_output_bytes + 1)
                session_id = response.headers.get("Mcp-Session-Id")
                if session_id:
                    self._session_id = session_id
                return self._decode_body(response.headers.get("Content-Type", ""), body)
        except urllib.error.HTTPError as exc:
            body = exc.read(self.max_output_bytes + 1).decode("utf-8", errors="replace")
            raise McpProtocolError(
                f"MCP HTTP request failed with status {exc.code}: {body[:500]}"
            ) from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            raise ToolExecutionError(f"MCP HTTP transport failed: {exc}") from exc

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
        )
        return client.call_tool(tool_name, arguments)

    raise ToolExecutionError(f"Unsupported MCP transport '{kind}'.")
