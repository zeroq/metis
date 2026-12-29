"""Policy-driven sensitive-data detection and deterministic redaction (#55).

Matched secret values are never persisted in scan findings, audit records,
events, or logs. Only rule names, masked previews, and hashes are retained.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

REDACTED_PREFIX = "[REDACTED"

# Each detector operates on text. The replacement callback returns the
# redacted value; findings record only safe metadata.
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
_CREDIT_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_PHONE_RE = re.compile(
    r"(?<![\w-])(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?![\w-])"
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

_AUTH_HEADER_RE = re.compile(
    r"(?im)(?P<prefix>\bauthorization\s*:\s*)(?P<scheme>(?:bearer|basic|token)\s+)?"
    r"(?P<value>[^\r\n]+)"
)
_COOKIE_HEADER_RE = re.compile(
    r"(?im)(?P<prefix>\b(?:set-)?cookie\s*:\s*)(?P<value>[^\r\n]+)"
)
_BEARER_RE = re.compile(
    r"(?i)\b(?P<scheme>bearer|basic)\s+(?P<value>[A-Za-z0-9._~+/=-]{4,})"
)
_SECRET_ASSIGN_RE = re.compile(
    r"""(?ix)(?P<prefix>\b(?P<key>
        password|passwd|pwd|secret|client[_-]?secret|private[_-]?key|
        token|access[_-]?token|refresh[_-]?token|id[_-]?token|
        api[_-]?key|apikey|x-api-key|session[_-]?id|session|
        csrf[_-]?token|auth[_-]?token
    )\s*["']?\s*[:=]\s*["']?)(?P<value>[^\s,;&"'\r\n]+)"""
)
_QUERY_SECRET_RE = re.compile(
    r"(?i)(?P<prefix>[?&](?:token|access_token|api_key|apikey|password|secret)=)"
    r"(?P<value>[^&\s#]+)"
)
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL,
)


@dataclass
class DetectedMatch:
    category: str
    rule_name: str
    severity: str
    start: int
    end: int
    original: str

    def to_finding(self) -> dict:
        masked = mask_value(self.original)
        return {
            "category": self.category,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "preview": masked,
            "match_sha256": hashlib.sha256(self.original.encode("utf-8")).hexdigest(),
            "suggested_replacement": f"[REDACTED:{self.rule_name}]",
        }


def mask_value(value: str) -> str:
    """Return a non-reversible, short masked representation of a match."""
    if not value:
        return ""
    # Do not leak secrets via preview; retain only shape/length.
    return f"[masked:{len(value)} chars]"


def _luhn_valid(value: str) -> bool:
    digits = [int(char) for char in value if char.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _policy_patterns(policy: dict) -> list[tuple[str, str, re.Pattern]]:
    """Return (rule_name, category, compiled pattern) detectors for a policy."""
    detectors: list[tuple[str, str, re.Pattern]] = [
        ("PRIVATE_KEY", "SECRET", _PRIVATE_KEY_BLOCK_RE),
        ("AUTHORIZATION_HEADER", "SECRET", _AUTH_HEADER_RE),
        ("COOKIE_HEADER", "SECRET", _COOKIE_HEADER_RE),
        ("BEARER_TOKEN", "SECRET", _BEARER_RE),
        ("SECRET_ASSIGNMENT", "SECRET", _SECRET_ASSIGN_RE),
        ("QUERY_SECRET", "SECRET", _QUERY_SECRET_RE),
    ]
    pii = set(policy.get("pii_patterns") or [])
    if "EMAIL" in pii:
        detectors.append(("EMAIL", "PII", _EMAIL_RE))
    if "SSN" in pii:
        detectors.append(("SSN", "PII", _SSN_RE))
    if "CREDIT_CARD" in pii:
        detectors.append(("CREDIT_CARD", "PII", _CREDIT_CARD_RE))
    if "PHONE" in pii:
        detectors.append(("PHONE", "PII", _PHONE_RE))
    if "IPV4" in pii:
        detectors.append(("IPV4", "PII", _IPV4_RE))
    for item in policy.get("custom_patterns") or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        pattern = item.get("pattern")
        if not name or not isinstance(pattern, str) or not pattern:
            continue
        flags = re.IGNORECASE if item.get("case_insensitive") else 0
        try:
            compiled = re.compile(pattern, flags)
        except re.error:
            continue
        detectors.append((f"CUSTOM:{name}", "CUSTOM", compiled))
    return detectors


def _replacement(match: re.Match, rule_name: str) -> str:
    groups = match.groupdict()
    if rule_name == "AUTHORIZATION_HEADER":
        prefix = groups.get("prefix") or ""
        scheme = groups.get("scheme") or ""
        return f"{prefix}{scheme}[REDACTED:AUTHORIZATION]"
    if rule_name == "COOKIE_HEADER":
        return f"{groups.get('prefix') or ''}[REDACTED:COOKIE]"
    if rule_name in ("BEARER_TOKEN",):
        return f"{groups.get('scheme') or groups.get('scheme') or ''} [REDACTED:TOKEN]".strip()
    if rule_name in (
        "SECRET_ASSIGNMENT",
        "QUERY_SECRET",
    ):
        prefix = groups.get("prefix") or ""
        return f"{prefix}[REDACTED:SECRET]"
    return f"[REDACTED:{rule_name}]"


def _is_pii_valid(rule_name: str, value: str) -> bool:
    if rule_name == "CREDIT_CARD":
        return _luhn_valid(value)
    if rule_name == "IPV4":
        parts = value.split(".")
        return len(parts) == 4 and all(0 <= int(part) <= 255 for part in parts)
    return True


def scan_and_redact_text(text: str, policy: dict | None = None) -> dict:
    """Detect sensitive values and return redacted text plus safe findings."""
    policy = policy or {}
    redacted = text
    findings: list[dict] = []
    seen_spans: set[tuple[str, int, int]] = set()

    for rule_name, category, pattern in _policy_patterns(policy):
        matches = list(pattern.finditer(redacted))
        if not matches:
            continue
        # Filter invalid PII patterns (Luhn/IP bounds) and skip placeholders
        # produced by earlier redaction passes before replacing.
        valid_matches = []
        for match in matches:
            text_value = match.group(0)
            value_group = match.groupdict().get("value")
            candidate = value_group if value_group is not None else text_value
            if "[REDACTED" in candidate or "[REDACTED" in text_value and value_group is None:
                continue
            if (
                rule_name in ("AUTHORIZATION_HEADER", "COOKIE_HEADER")
                or rule_name.startswith("CUSTOM:")
                or _is_pii_valid(rule_name, text_value)
            ):
                valid_matches.append(match)
        if not valid_matches:
            continue
        pieces: list[str] = []
        cursor = 0
        changed = False
        for match in valid_matches:
            start, end = match.span()
            key = (rule_name, start, end)
            if key in seen_spans:
                continue
            seen_spans.add(key)
            pieces.append(redacted[cursor:start])
            replacement = _replacement(match, rule_name)
            pieces.append(replacement)
            cursor = end
            changed = True
            detected = DetectedMatch(
                category=category,
                rule_name=rule_name,
                severity=(
                    "CRITICAL"
                    if rule_name in ("PRIVATE_KEY", "AUTHORIZATION_HEADER", "PASSWORD")
                    else "HIGH"
                    if category == "SECRET"
                    else "MEDIUM"
                ),
                start=start,
                end=end,
                original=match.group(0),
            )
            findings.append(detected.to_finding())
        if changed:
            pieces.append(redacted[cursor:])
            redacted = "".join(pieces)

    # Deduplicate identical rule findings on repeated matches but retain count
    # via distinct match hashes. The review queue remains readable.
    return {
        "redacted_text": redacted,
        "findings": findings,
        "changed": redacted != text,
        "detectors": [name for name, _category, _pattern in _policy_patterns(policy)],
    }


def is_scannable_media(media_type: str) -> bool:
    lowered = (media_type or "").lower()
    if lowered.startswith("text/"):
        return True
    return any(
        token in lowered
        for token in ("json", "xml", "javascript", "yaml", "csv", "x-www-form-urlencoded")
    )


def decode_for_scan(data: bytes, media_type: str) -> str | None:
    if not data or b"\x00" in data:
        return None
    if not is_scannable_media(media_type):
        # Best-effort scan for text masquerading as octet-stream.
        try:
            decoded = data.decode("utf-8")
        except UnicodeDecodeError:
            return None
        return decoded if decoded.isprintable() or "\n" in decoded or "\t" in decoded else None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def redact_bytes(data: bytes, media_type: str, policy: dict | None = None) -> dict:
    """Scan/redact bytes when textual; binary artifacts are returned unchanged."""
    text = decode_for_scan(data, media_type)
    if text is None:
        return {
            "redacted_bytes": data,
            "redacted_text": None,
            "findings": [],
            "changed": False,
            "detectors": [],
        }
    result = scan_and_redact_text(text, policy)
    return {
        "redacted_bytes": result["redacted_text"].encode("utf-8"),
        "redacted_text": result["redacted_text"],
        "findings": result["findings"],
        "changed": result["changed"],
        "detectors": result["detectors"],
    }
