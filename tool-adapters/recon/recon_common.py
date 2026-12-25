"""Shared standard-library helpers for the METIS recon adapter images.

These adapters run without third-party packages inside pinned Alpine images.
They perform bounded, deterministic operations and emit JSON for the runtime
normalizer; they never evaluate target content or shell out.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import random
import socket
import ssl
import struct
import tempfile
from typing import Any

DNS_TYPES = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
}
_TYPE_NAMES = {value: key for key, value in DNS_TYPES.items()}


def emit_json(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, sort_keys=True, ensure_ascii=True))


def read_resolvers() -> list[str]:
    servers: list[str] = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                parts = line.strip().split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    candidate = parts[1].split("%", 1)[0]
                    try:
                        ipaddress.ip_address(candidate)
                    except ValueError:
                        continue
                    if candidate not in servers:
                        servers.append(candidate)
    except OSError:
        pass
    return servers


def _encode_name(name: str) -> bytes:
    normalized = name.strip().rstrip(".")
    if not normalized:
        return b"\x00"
    try:
        labels = normalized.encode("idna").split(b".")
    except UnicodeError as exc:
        raise ValueError(f"invalid DNS name: {name}") from exc
    encoded = bytearray()
    for label in labels:
        if not 1 <= len(label) <= 63:
            raise ValueError(f"invalid DNS label in {name}")
        encoded.append(len(label))
        encoded.extend(label)
    encoded.append(0)
    if len(encoded) > 255:
        raise ValueError(f"DNS name too long: {name}")
    return bytes(encoded)


def _decode_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    next_offset = offset
    seen: set[int] = set()
    for _ in range(128):
        if offset >= len(data):
            raise ValueError("truncated DNS name")
        length = data[offset]
        if length == 0:
            if not jumped:
                next_offset = offset + 1
            return ".".join(labels), next_offset
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("truncated DNS pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if pointer in seen:
                raise ValueError("DNS compression loop")
            seen.add(pointer)
            if not jumped:
                next_offset = offset + 2
            jumped = True
            offset = pointer
            continue
        if length & 0xC0:
            raise ValueError("unsupported DNS label type")
        offset += 1
        if offset + length > len(data):
            raise ValueError("truncated DNS label")
        labels.append(data[offset : offset + length].decode("ascii", errors="replace"))
        offset += length
        if not jumped:
            next_offset = offset
    raise ValueError("DNS name too deep")


def _parse_rdata(data: bytes, offset: int, rtype: int, rdlength: int) -> str:
    end = offset + rdlength
    if end > len(data):
        raise ValueError("truncated DNS rdata")
    if rtype == 1 and rdlength == 4:
        return str(ipaddress.IPv4Address(data[offset:end]))
    if rtype == 28 and rdlength == 16:
        return str(ipaddress.IPv6Address(data[offset:end]))
    if rtype in (2, 5):
        name, _ = _decode_name(data, offset)
        return name
    if rtype == 15 and rdlength >= 3:
        preference = struct.unpack(">H", data[offset : offset + 2])[0]
        exchange, _ = _decode_name(data, offset + 2)
        return f"{preference} {exchange}"
    if rtype == 16:
        parts: list[str] = []
        cursor = offset
        while cursor < end:
            length = data[cursor]
            cursor += 1
            if cursor + length > end:
                raise ValueError("truncated TXT record")
            parts.append(data[cursor : cursor + length].decode("utf-8", errors="replace"))
            cursor += length
        return "".join(parts)
    if rtype == 6:
        mname, cursor = _decode_name(data, offset)
        rname, cursor = _decode_name(data, cursor)
        if cursor + 20 > end:
            raise ValueError("truncated SOA record")
        numbers = struct.unpack(">IIIII", data[cursor : cursor + 20])
        return " ".join([mname, rname, *[str(item) for item in numbers]])
    if rtype == 33 and rdlength >= 7:
        priority, weight, port = struct.unpack(">HHH", data[offset : offset + 6])
        target, _ = _decode_name(data, offset + 6)
        return f"{priority} {weight} {port} {target}"
    return data[offset:end].hex()


def query_dns(
    servers: list[str], name: str, qtype: str, timeout: float = 3.0
) -> list[str]:
    """Send a bounded UDP DNS query and return decoded answer values."""
    type_code = DNS_TYPES[qtype]
    query_name = _encode_name(name)
    query_id = random.randrange(0, 65536)
    query = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    query += query_name + struct.pack(">HH", type_code, 1)
    values: list[str] = []
    last_error: Exception | None = None

    for server in servers:
        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(query, (server, 53))
            response, _ = sock.recvfrom(4096)
        except OSError as exc:
            last_error = exc
            continue
        finally:
            sock.close()
        if len(response) < 12:
            last_error = ValueError("short DNS response")
            continue
        resp_id, flags, qdcount, ancount, _, _ = struct.unpack(
            ">HHHHHH", response[:12]
        )
        if resp_id != query_id or not flags & 0x8000:
            last_error = ValueError("mismatched DNS response")
            continue
        rcode = flags & 0x000F
        if rcode not in (0, 3):
            last_error = ValueError(f"DNS server returned rcode {rcode}")
            continue
        offset = 12
        try:
            for _ in range(qdcount):
                _, offset = _decode_name(response, offset)
                offset += 4
                if offset > len(response):
                    raise ValueError("truncated DNS question")
            for _ in range(min(ancount, 200)):
                _, offset = _decode_name(response, offset)
                if offset + 10 > len(response):
                    raise ValueError("truncated DNS answer")
                _, rtype, _rclass, _ttl, rdlength = struct.unpack(
                    ">HHIH", response[offset : offset + 10]
                )
                offset += 10
                value = _parse_rdata(response, offset, rtype, rdlength)
                offset += rdlength
                if _TYPE_NAMES.get(rtype) == qtype and value:
                    values.append(value)
        except ValueError as exc:
            last_error = exc
            continue
        return values

    if last_error is not None:
        raise last_error
    raise OSError("no DNS resolver configured")


def resolve_host(host: str, family: int) -> list[str]:
    infos = socket.getaddrinfo(host, None, family=family, type=socket.SOCK_STREAM)
    addresses: list[str] = []
    for info in infos:
        address = info[4][0].split("%", 1)[0]
        if address not in addresses:
            addresses.append(address)
    return addresses


def _dn_to_text(dn: Any) -> str:
    if not isinstance(dn, (tuple, list)):
        return ""
    parts: list[str] = []
    for rdn in dn:
        if not isinstance(rdn, (tuple, list)):
            continue
        for pair in rdn:
            if isinstance(pair, (tuple, list)) and len(pair) == 2:
                parts.append(f"{pair[0]}={pair[1]}")
            elif isinstance(pair, str):
                parts.append(pair)
    return ", ".join(parts)


def tls_peer_metadata(host: str, port: int, timeout: float = 8.0) -> dict[str, Any]:
    """Connect and extract TLS/certificate metadata without hostname verification.

    METIS inspects certificates for in-scope assessment targets whose
    certificates may be self-signed or expired. Scope is enforced by the
    runtime before and after tool execution.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with (
        socket.create_connection((host, int(port)), timeout=timeout) as raw,
        context.wrap_socket(raw, server_hostname=host) as conn,
    ):
        der = conn.getpeercert(binary_form=True)
        protocol = conn.version() or ""
        cipher_info = conn.cipher()
        cipher = cipher_info[0] if cipher_info else ""
    result: dict[str, Any] = {"host": host, "port": int(port), "protocol": protocol}
    if cipher:
        result["cipher"] = cipher
    if not der:
        return result
    certificate: dict[str, Any] = {
        "fingerprint_sha256": hashlib.sha256(der).hexdigest(),
    }
    pem = ssl.DER_cert_to_PEM_cert(der)
    temp_name = ""
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".pem", delete=False, encoding="ascii"
        ) as temp:
            temp.write(pem)
            temp_name = temp.name
        decoded = ssl._ssl._test_decode_cert(temp_name)  # type: ignore[attr-defined]
    except (OSError, ssl.SSLError):
        decoded = {}
    finally:
        if temp_name:
            try:
                import os

                os.unlink(temp_name)
            except OSError:
                pass
    if isinstance(decoded, dict):
        subject = _dn_to_text(decoded.get("subject"))
        issuer = _dn_to_text(decoded.get("issuer"))
        if subject:
            certificate["subject"] = subject
        if issuer:
            certificate["issuer"] = issuer
        if decoded.get("serialNumber"):
            certificate["serial_number"] = str(decoded["serialNumber"])
        if decoded.get("notBefore"):
            certificate["not_before"] = str(decoded["notBefore"])
        if decoded.get("notAfter"):
            certificate["not_after"] = str(decoded["notAfter"])
        sans: list[str] = []
        for entry in decoded.get("subjectAltName", ()):
            if (
                isinstance(entry, (tuple, list))
                and len(entry) == 2
                and entry[0] == "DNS"
                and entry[1]
            ):
                sans.append(str(entry[1]))
        if sans:
            certificate["sans"] = sans[:100]
    result["certificate"] = certificate
    return result
