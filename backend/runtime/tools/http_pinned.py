"""Pinned HTTP(S) connections and bounded response reads for controlled clients.

Connections resolve once through the egress policy and then connect to the
validated IP while preserving the Host header and TLS SNI, preventing DNS
rebinding between validation and connect (#49/#70).
"""

from __future__ import annotations

import http.client
import socket
import ssl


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
