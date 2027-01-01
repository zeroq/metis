"""Loopback recording proxy for controlled tool traffic (#70).

The proxy is started per tool invocation/engagement and bound to localhost.
Plain HTTP forward-proxy requests are fully captured through the traffic
service (sanitized headers + evidence-backed bodies). HTTPS ``CONNECT``
requests are scope-checked and tunneled with metadata capture; full TLS
interception requires a deployment-controlled MITM egress proxy and is left
deliberately opt-in rather than generating trusted interception CAs in the
worker. Blocked out-of-scope requests are refused before any upstream socket
is opened.
"""

from __future__ import annotations

import http.client
import json
import logging
import select
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Self
from urllib.parse import urlsplit

from django.db import close_old_connections

from .http_pinned import pinned_connection, read_response_bounded
from .network_policy import EgressBlocked, EgressPolicy

logger = logging.getLogger("metis.runtime.tools.traffic_proxy")


class _ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "METIS-Recording-Proxy"

    def log_message(self, format, *args):
        logger.debug("recording proxy: " + format, *args)

    @property
    def owner(self):
        return self.server.owner  # type: ignore[attr-defined]

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _validate(self, url: str):
        owner = self.owner
        policy = EgressPolicy(owner.engagement)
        return policy.validate_or_raise(url, stage="proxy")

    @staticmethod
    def _connect_host(decision, fallback: str) -> str:
        if decision is None:
            return fallback
        attempted_ip = getattr(decision, "attempted_ip", "") or ""
        if attempted_ip:
            return attempted_ip
        resolved = getattr(decision, "resolved_addresses", ()) or ()
        if resolved:
            return resolved[0]
        raise EgressBlocked(
            f"No validated address available for proxy target '{fallback}'."
        )

    def _handle_http(self):
        owner = self.owner
        started = time.monotonic()
        raw_url = self.path
        parsed = urlsplit(raw_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            self._send_json(400, {"detail": "Proxy requests require an absolute http(s) URL."})
            return
        method = self.command.upper()
        try:
            decision = self._validate(raw_url)
        except EgressBlocked as exc:
            self._send_json(403, {"detail": str(exc), "blocked": True})
            return
        except Exception as exc:  # noqa: BLE001 - fail closed on validation errors
            self._send_json(403, {"detail": f"Scope validation failed: {exc}"})
            return

        headers = {key: value for key, value in self.headers.items()}
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            self._send_json(501, {"detail": "Chunked proxy requests are not supported."})
            return
        try:
            content_length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._send_json(400, {"detail": "Invalid Content-Length."})
            return
        if content_length < 0 or content_length > owner.max_request_bytes:
            self._send_json(413, {"detail": "Request body exceeds capture limit."})
            return
        request_body = self.rfile.read(content_length) if content_length else b""

        forward_headers = {
            key: value
            for key, value in headers.items()
            if key.lower()
            not in ("proxy-connection", "proxy-authorization", "connection", "host")
        }
        forward_headers["Host"] = parsed.netloc

        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        connect_host = self._connect_host(decision, parsed.hostname or "")
        response_body = b""
        response_truncated = False
        response_incomplete_reason = ""
        response_expected_length = None
        response_bytes_received = None
        response_read_error = ""
        status_code = None
        reason = ""
        response_headers: list[tuple[str, str]] = []
        capture_error = ""
        headers_sent = False
        try:
            connection = pinned_connection(
                parsed.scheme,
                parsed.hostname,
                port,
                connect_host=connect_host,
                timeout=owner.timeout_seconds,
            )
            try:
                connection.request(
                    method,
                    path,
                    body=request_body if request_body else None,
                    headers=forward_headers,
                )
                response = connection.getresponse()
                status_code = response.status
                reason = response.reason or ""
                response_headers = list(response.getheaders())
                self.send_response(status_code, reason)
                for key, value in response_headers:
                    if key.lower() in (
                        "transfer-encoding",
                        "connection",
                        "content-length",
                        "server",
                        "date",
                    ):
                        continue
                    self.send_header(key, value)
                self.send_header("Connection", "close")
                self.end_headers()
                headers_sent = True

                def forward_chunk(chunk: bytes) -> None:
                    self.wfile.write(chunk)
                    self.wfile.flush()

                read_result = read_response_bounded(
                    response,
                    owner.max_capture_bytes,
                    response_headers=response_headers,
                    on_chunk=forward_chunk,
                    stream_all=True,
                )
                response_body = read_result.body
                response_truncated = read_result.size_truncated
                response_incomplete_reason = read_result.incomplete_reason
                response_expected_length = read_result.expected_length
                response_bytes_received = read_result.bytes_received
                response_read_error = read_result.read_error
                if response_incomplete_reason or response_read_error:
                    capture_error = capture_error or (
                        response_read_error
                        or f"Response capture incomplete: {response_incomplete_reason}"
                    )
                self.close_connection = True
            finally:
                connection.close()
        except (OSError, http.client.HTTPException) as exc:
            capture_error = f"{type(exc).__name__}: {exc}"
            if not headers_sent:
                try:
                    self._send_json(
                        502,
                        {"detail": "Upstream request failed.", "error": str(exc)[:300]},
                    )
                except OSError:
                    pass
        finally:
            duration_ms = int((time.monotonic() - started) * 1000)
            owner.record(
                method=method,
                url=raw_url,
                request_headers=headers,
                request_body=request_body,
                status_code=status_code,
                reason_phrase=reason,
                response_headers=response_headers,
                response_body=response_body,
                response_truncated=response_truncated,
                duration_ms=duration_ms,
                capture_error=capture_error,
                response_incomplete_reason=response_incomplete_reason,
                response_expected_length=response_expected_length,
                response_bytes_received=response_bytes_received,
                response_read_error=response_read_error,
            )

    def do_GET(self):
        self._handle_http()

    def do_POST(self):
        self._handle_http()

    def do_PUT(self):
        self._handle_http()

    def do_PATCH(self):
        self._handle_http()

    def do_DELETE(self):
        self._handle_http()

    def do_HEAD(self):
        self._handle_http()

    def do_OPTIONS(self):
        self._handle_http()

    def do_CONNECT(self):
        owner = self.owner
        started = time.monotonic()
        target = self.path
        if ":" in target:
            host, port_text = target.rsplit(":", 1)
            try:
                port = int(port_text)
            except ValueError:
                self._send_json(400, {"detail": "Invalid CONNECT port."})
                return
        else:
            host, port = target, 443
        url = f"https://{host}:{port}/"
        try:
            decision = self._validate(url)
        except EgressBlocked as exc:
            self._send_json(403, {"detail": str(exc), "blocked": True})
            return
        except Exception as exc:  # noqa: BLE001 - fail closed on validation errors
            self._send_json(403, {"detail": f"Scope validation failed: {exc}"})
            return
        try:
            connect_host = self._connect_host(decision, host)
            upstream = socket.create_connection(
                (connect_host, port), timeout=owner.timeout_seconds
            )
        except OSError as exc:
            self._send_json(502, {"detail": "Upstream connection failed.", "error": str(exc)[:300]})
            return
        self.send_response(200, "Connection Established")
        self.end_headers()
        client = self.connection
        try:
            sockets = [client, upstream]
            while True:
                readable, _, _ = select.select(sockets, [], [], owner.timeout_seconds)
                if not readable:
                    break
                for sock in readable:
                    data = sock.recv(65536)
                    if not data:
                        return
                    other = upstream if sock is client else client
                    other.sendall(data)
        except OSError:
            pass
        finally:
            upstream.close()
            owner.record(
                method="CONNECT",
                url=url,
                request_headers={"Host": f"{host}:{port}"},
                request_body=b"",
                status_code=200,
                reason_phrase="Connection Established",
                response_headers={},
                response_body=b"",
                response_truncated=False,
                duration_ms=int((time.monotonic() - started) * 1000),
                capture_error="",
                metadata={"tls_intercepted": False, "connect_tunnel": True},
            )


class RecordingProxyServer:
    """Start a loopback recording forward proxy bound to one engagement context."""

    def __init__(
        self,
        engagement,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        source: str = "PROXY",
        captured_by=None,
        timeout_seconds: int = 30,
        max_request_bytes: int = 4 * 1024 * 1024,
        max_capture_bytes: int | None = None,
        extra: dict | None = None,
        tool_invocation=None,
        tool_id: str = "",
        tool_version: str = "",
        agent_run_id=None,
        task_id=None,
    ) -> None:
        from apps.traffic.models import TrafficExchange
        from apps.traffic.services import max_body_bytes

        self.engagement = engagement
        self.source = source
        self.captured_by = captured_by
        self.timeout_seconds = timeout_seconds
        self.max_request_bytes = max_request_bytes
        self.max_capture_bytes = max_capture_bytes or max_body_bytes()
        self.extra = dict(extra or {})
        self.tool_invocation = tool_invocation
        self.tool_id = tool_id
        self.tool_version = tool_version
        self.agent_run_id = agent_run_id
        self.task_id = task_id
        self._server = ThreadingHTTPServer((host, port), _ProxyHandler)
        self._server.daemon_threads = True
        self._server.owner = self  # type: ignore[attr-defined]
        self._thread: threading.Thread | None = None
        # Validate source choice eagerly for configuration errors.
        if source not in TrafficExchange.Source.values:
            raise ValueError(f"Invalid traffic source '{source}'.")
        self.host, self.port = self._server.server_address[:2]

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def proxy_environment(self) -> dict[str, str]:
        return {
            "HTTP_PROXY": self.url,
            "HTTPS_PROXY": self.url,
            "http_proxy": self.url,
            "https_proxy": self.url,
            "ALL_PROXY": self.url,
            "all_proxy": self.url,
        }

    def record(
        self,
        *,
        method: str,
        url: str,
        request_headers,
        request_body: bytes,
        status_code,
        reason_phrase: str,
        response_headers,
        response_body: bytes,
        response_truncated: bool,
        duration_ms: int,
        capture_error: str,
        metadata: dict | None = None,
        response_incomplete_reason: str = "",
        response_expected_length: int | None = None,
        response_bytes_received: int | None = None,
        response_read_error: str = "",
    ) -> None:
        from apps.traffic import services as traffic_services

        close_old_connections()
        try:
            merged = {**self.extra, **(metadata or {})}
            if response_truncated:
                merged["response_body_truncated"] = True
            traffic_services.capture_exchange(
                engagement=self.engagement,
                method=method,
                url=url,
                request_headers=request_headers,
                request_body=request_body,
                status_code=status_code,
                reason_phrase=reason_phrase,
                response_headers=response_headers,
                response_body=response_body,
                duration_ms=duration_ms,
                source=self.source,
                tool_invocation=self.tool_invocation,
                tool_id=self.tool_id,
                tool_version=self.tool_version,
                agent_run_id=self.agent_run_id,
                task_id=self.task_id,
                captured_by=self.captured_by,
                metadata=merged,
                capture_error=capture_error,
                response_incomplete_reason=response_incomplete_reason,
                response_expected_length=response_expected_length,
                response_bytes_received=response_bytes_received,
                response_read_error=response_read_error,
            )
        except Exception:
            logger.exception("Failed to persist captured traffic exchange.")
        finally:
            close_old_connections()

    def start(self) -> Self:
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
            name=f"metis-traffic-proxy-{self.port}",
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)

    def __enter__(self) -> Self:
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()
