import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from runtime.tools.exceptions import McpProtocolError, ToolTimeoutError
from runtime.tools.mcp import McpHttpClient, McpStdioClient

STDIO_SERVER = r"""
import json
import sys

for line in sys.stdin:
    message = json.loads(line)
    method = message.get("method")
    if message.get("id") is None:
        continue
    if method == "initialize":
        result = {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "fake-mcp", "version": "1.0.0"},
        }
    elif method == "tools/call":
        arguments = message.get("params", {}).get("arguments", {})
        if arguments.get("fail"):
            print(json.dumps({
                "jsonrpc": "2.0",
                "id": message["id"],
                "error": {"code": -32000, "message": "deliberate failure"},
            }), flush=True)
            continue
        result = {
            "content": [{"type": "text", "text": "fetched " + arguments.get("url", "")}],
            "isError": False,
        }
    else:
        continue
    note = {"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": "working"}}
    response = {"jsonrpc": "2.0", "id": message["id"], "result": result}
    sys.stdout.write(json.dumps(note) + "\n" + json.dumps(response) + "\n")
    sys.stdout.flush()
"""

SILENT_SERVER = r"""
import time
time.sleep(30)
"""


def stdio_client(tmp_path, script, timeout=5, max_bytes=4096):
    path = tmp_path / "server.py"
    path.write_text(script, encoding="utf-8")
    return McpStdioClient(
        command=[sys.executable, str(path)],
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        timeout_seconds=timeout,
        max_output_bytes=max_bytes,
    )


def test_stdio_client_initializes_and_calls_tool(tmp_path):
    client = stdio_client(tmp_path, STDIO_SERVER)
    result = client.call_tool("fetch", {"url": "https://inscope.example.local"})

    assert result.is_error is False
    assert result.text == "fetched https://inscope.example.local"


def test_stdio_client_surfaces_server_errors(tmp_path):
    client = stdio_client(tmp_path, STDIO_SERVER)
    with pytest.raises(McpProtocolError, match="deliberate failure"):
        client.call_tool("fetch", {"url": "https://inscope.example.local", "fail": True})


def test_stdio_client_times_out_silent_server(tmp_path):
    client = stdio_client(tmp_path, SILENT_SERVER, timeout=1)
    with pytest.raises(ToolTimeoutError):
        client.call_tool("fetch", {"url": "https://inscope.example.local"})


class _McpHandler(BaseHTTPRequestHandler):
    received_session_header = None
    sse = False

    def log_message(self, *args):
        return

    def _reply(self, status, payload, extra_headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        if self.sse:
            self.send_header("Content-Type", "text/event-stream")
            body = b"data: " + body + b"\n\n"
        else:
            self.send_header("Content-Type", "application/json")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        message = json.loads(self.rfile.read(length) or b"{}")
        type(self).received_session_header = self.headers.get("Mcp-Session-Id")

        if message.get("method") == "initialize":
            self._reply(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": message["id"],
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "fake-http", "version": "1.0.0"},
                    },
                },
                {"Mcp-Session-Id": "session-123"},
            )
            return
        if message.get("method") == "notifications/initialized":
            self.send_response(202)
            self.end_headers()
            return
        if message.get("method") == "tools/call":
            arguments = message.get("params", {}).get("arguments", {})
            self._reply(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": message["id"],
                    "result": {
                        "content": [
                            {"type": "text", "text": "http " + arguments.get("url", "")}
                        ],
                        "isError": False,
                    },
                },
            )
            return
        self.send_response(404)
        self.end_headers()


@pytest.fixture
def http_server():
    servers = []

    def start(sse=False):
        handler = type("Handler", (_McpHandler,), {"sse": sse})
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        servers.append((server, thread))
        return f"http://127.0.0.1:{server.server_port}/mcp", handler

    yield start
    for server, thread in servers:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.mark.parametrize("sse", [False, True])
def test_http_client_handles_json_and_sse_responses(http_server, sse):
    url, handler = http_server(sse=sse)
    client = McpHttpClient(url=url, timeout_seconds=5, max_output_bytes=4096)
    result = client.call_tool("fetch", {"url": "https://inscope.example.local"})

    assert result.text == "http https://inscope.example.local"
    assert handler.received_session_header == "session-123"
