"""Authoritative runtime network egress and redirect scope enforcement (#49).

Scope rules define the engagement boundary. This module additionally validates
every literal target and every DNS-resolved IPv4/IPv6 address against scope
exclusion rules and global safety blocks (loopback, link-local, cloud metadata,
multicast, unspecified, and private/non-global ranges unless explicitly
authorized by CIDR scope). Decisions are recorded in a sanitized audit form.

Application-level preflight protects tool dispatch; the MCP HTTP client also
revalidates every redirect hop and connects to the validated address directly
to prevent DNS rebinding. Deployments that need host-level enforcement for
arbitrary CLI or stdio child processes can configure a controlled egress proxy,
Docker network, and fail-closed proxy requirement (see docs/deployment.md).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from .exceptions import ToolPolicyViolation

try:  # pragma: no cover - settings may be unavailable in isolated unit use
    from django.conf import settings as _django_settings
except Exception:  # noqa: BLE001
    _django_settings = None

_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("fd00:ec2::254"),
        ipaddress.ip_address("100.100.100.200"),
    }
)
_METADATA_HOSTNAMES = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)
_MAX_AUDIT_DECISIONS = 100
_PROXY_ENV_KEYS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
)


def _setting(name: str, default: Any) -> Any:
    if _django_settings is None:
        return default
    try:
        return getattr(_django_settings, name, default)
    except Exception:  # noqa: BLE001 - settings not configured
        return default


def _setting_int(name: str, default: int, *, minimum: int = 0, maximum: int = 100000) -> int:
    try:
        value = int(_setting(name, default))
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(maximum, value))


def max_redirect_hops() -> int:
    """Maximum redirects followed by controlled HTTP egress clients."""
    return _setting_int("METIS_EGRESS_MAX_REDIRECTS", 3, minimum=0, maximum=20)


def max_resolved_addresses() -> int:
    """Bound DNS answers validated per target to avoid unbounded work."""
    return _setting_int("METIS_EGRESS_MAX_RESOLVED_ADDRESSES", 32, minimum=1, maximum=256)


def docker_egress_network(default: str = "none") -> str:
    """Return an optional deployment-controlled Docker network override."""
    configured = str(_setting("METIS_EGRESS_DOCKER_NETWORK", "") or "").strip()
    return configured or default


def egress_proxy_url() -> str:
    raw = str(_setting("METIS_EGRESS_PROXY_URL", "") or "").strip()
    return raw


def egress_proxy_required() -> bool:
    raw = _setting("METIS_EGRESS_PROXY_REQUIRED", False)
    if isinstance(raw, bool):
        return raw
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def validate_proxy_configuration() -> tuple[str, str]:
    """Return ``(proxy_url, error)``; invalid configured URLs fail closed."""
    raw = egress_proxy_url()
    if not raw:
        return "", ""
    try:
        parsed = urlparse(raw)
    except ValueError:
        return raw, "Configured egress proxy URL is invalid."
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return raw, "Configured egress proxy URL must use http(s) with a hostname."
    try:
        _ = parsed.port
    except ValueError:
        return raw, "Configured egress proxy URL has an invalid port."
    return raw, ""


def egress_proxy_environment() -> dict[str, str]:
    """Controlled proxy environment for CLI/MCP child processes, if configured."""
    proxy_url, error = validate_proxy_configuration()
    if error or not proxy_url:
        return {}
    return {key: proxy_url for key in _PROXY_ENV_KEYS}


def extract_target_host(target: str) -> str:
    """Return a normalized hostname/IP from a URL, host:port, or bare target."""
    raw = str(target or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        try:
            return (urlparse(raw).hostname or "").lower().rstrip(".")
        except ValueError:
            return ""
    host = raw.split("/", 1)[0]
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    else:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            host = host.split(":", 1)[0]
    return host.lower().rstrip(".")


def _unwrap_ip(ip):
    """Normalize IPv4-mapped IPv6 addresses to their IPv4 form for checks."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def address_safety_block_reason(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> str | None:
    """Return a deterministic global safety reason for an address (no scope)."""
    original = ip
    effective = _unwrap_ip(ip)
    if original in _METADATA_IPS or effective in _METADATA_IPS:
        return "link-local or cloud metadata address"
    if effective.is_loopback:
        return "loopback address"
    if effective.is_link_local:
        return "link-local or cloud metadata address"
    if effective.is_multicast:
        return "multicast address"
    if effective.is_unspecified:
        return "unspecified address"
    return None


def _explicit_cidr_allows(engagement, ip) -> bool:
    from apps.engagements.models import ScopeRule

    candidates = {ip, _unwrap_ip(ip)}
    for rule in engagement.scope_rules.filter(
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.CIDR,
    ):
        try:
            network = ipaddress.ip_network(rule.pattern, strict=False)
        except ValueError:
            continue
        for candidate in candidates:
            if network.version == candidate.version and candidate in network:
                return True
    return False


def _excluded_ip_reason(engagement, ip) -> str | None:
    from apps.engagements.models import ScopeRule

    candidates = {ip, _unwrap_ip(ip)}
    for rule in engagement.scope_rules.filter(
        rule_type=ScopeRule.RuleType.EXCLUDE,
        target_kind=ScopeRule.TargetKind.CIDR,
    ):
        try:
            network = ipaddress.ip_network(rule.pattern, strict=False)
        except ValueError:
            continue
        for candidate in candidates:
            if network.version == candidate.version and candidate in network:
                return f"Resolved address matched EXCLUDE rule {rule.pattern}."
    return None


def scoped_address_block_reason(
    engagement, ip, *, direct_scope: bool = False
) -> str | None:
    """Return a safety/scope reason for an IP, including private defaults."""
    reason = address_safety_block_reason(ip)
    if reason:
        return reason
    effective = _unwrap_ip(ip)
    non_global = effective.is_private or effective.is_reserved or not effective.is_global
    if non_global and not direct_scope and not _explicit_cidr_allows(engagement, ip):
        return "private address not explicitly authorized by CIDR scope"
    return None


def safety_block_reason(target: str) -> str | None:
    """Return a deterministic reason when a target literal is always unsafe."""
    host = extract_target_host(target)
    if not host:
        return None
    if host in _METADATA_HOSTNAMES:
        return "cloud metadata hostname"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    return address_safety_block_reason(ip)


@dataclass(frozen=True)
class EgressDecision:
    """One deterministic egress policy decision (also persisted as audit)."""

    allowed: bool
    stage: str
    attempted_host: str
    reason: str = ""
    attempted_ip: str = ""
    resolved_addresses: tuple[str, ...] = ()
    redirect_hop: int | None = None
    target_kind: str = ""

    def audit_record(self) -> dict:
        record: dict[str, Any] = {
            "allowed": self.allowed,
            "stage": self.stage,
            "attempted_host": self.attempted_host[:255],
            "attempted_ip": self.attempted_ip[:64],
            "resolved_addresses": [
                str(address)[:64]
                for address in self.resolved_addresses[:256]
            ],
            "reason": self.reason[:500],
        }
        if self.redirect_hop is not None:
            record["redirect_hop"] = int(self.redirect_hop)
        if self.target_kind:
            record["target_kind"] = self.target_kind[:32]
        return record


@dataclass
class EgressAudit:
    """Sanitized collector for egress/DNS/redirect decisions of one invocation."""

    decisions: list[dict] = field(default_factory=list)

    def record(self, decision: EgressDecision) -> None:
        if len(self.decisions) >= _MAX_AUDIT_DECISIONS:
            return
        from apps.events.sanitize import sanitize_data

        cleaned = sanitize_data(decision.audit_record())
        if isinstance(cleaned, dict):
            self.decisions.append(cleaned)

    def has_blocked(self) -> bool:
        return any(not item.get("allowed", True) for item in self.decisions)

    def blocked_decisions(self) -> list[dict]:
        return [item for item in self.decisions if not item.get("allowed", True)]

    def to_dict(self) -> dict:
        return {"schema_version": 1, "decisions": list(self.decisions)}


class EgressBlocked(ToolPolicyViolation):
    """Raised when runtime egress validation blocks a target or redirect."""

    def __init__(self, message: str, *, decision: EgressDecision | None = None) -> None:
        super().__init__(message)
        self.decision = decision


class EgressPolicy:
    """Resolve and validate network targets against engagement scope/safety."""

    def __init__(
        self,
        engagement,
        *,
        scope_validator=None,
        audit: EgressAudit | None = None,
    ) -> None:
        if scope_validator is None:
            from apps.engagements.scope import ScopeValidator

            scope_validator = ScopeValidator(engagement)
        self.engagement = engagement
        self.scope_validator = scope_validator
        self.audit = audit or EgressAudit()
        self.max_addresses = max_resolved_addresses()
        self.max_redirects = max_redirect_hops()

    # ------------------------------------------------------------- resolution

    def _resolve(self, host: str) -> tuple[list[str], str]:
        from apps.engagements import recon_scope

        try:
            raw_addresses = recon_scope.resolve_hostname(host)
        except Exception as exc:  # noqa: BLE001 - resolver failures fail closed
            detail = str(exc).strip() or type(exc).__name__
            return [], detail[:200]
        normalized: list[str] = []
        for raw in raw_addresses or []:
            try:
                address = str(ipaddress.ip_address(str(raw).strip()))
            except ValueError:
                return [], "resolver returned an invalid address"
            if address not in normalized:
                normalized.append(address)
        if not normalized:
            return [], "resolver returned no addresses"
        if len(normalized) > self.max_addresses:
            return normalized[: self.max_addresses], "too many addresses"
        return normalized, ""

    # -------------------------------------------------------------- decisions

    def _record(
        self,
        *,
        allowed: bool,
        stage: str,
        host: str,
        reason: str = "",
        attempted_ip: str = "",
        addresses: list[str] | tuple[str, ...] = (),
        hop: int | None = None,
        target_kind: str = "",
    ) -> EgressDecision:
        decision = EgressDecision(
            allowed=allowed,
            stage=stage,
            attempted_host=host,
            attempted_ip=attempted_ip,
            resolved_addresses=tuple(addresses),
            reason=reason,
            redirect_hop=hop,
            target_kind=target_kind,
        )
        self.audit.record(decision)
        return decision

    def record_configuration_block(
        self, *, reason: str, stage: str = "configuration", target: str = ""
    ) -> EgressDecision:
        host = extract_target_host(target) if target else ""
        return self._record(
            allowed=False,
            stage=stage,
            host=host,
            reason=reason,
            target_kind="configuration",
        )

    def record_redirect_block(
        self,
        *,
        target: str,
        reason: str,
        hop: int | None,
    ) -> EgressDecision:
        host = extract_target_host(target) if target else ""
        is_ip = _is_ip_literal(host)
        return self._record(
            allowed=False,
            stage="redirect",
            host=host,
            reason=reason,
            attempted_ip=host if is_ip else "",
            addresses=(host,) if is_ip else (),
            hop=hop,
            target_kind="ip" if is_ip else "hostname",
        )

    def evaluate_target(
        self,
        target: str,
        *,
        stage: str = "preflight",
        hop: int | None = None,
    ) -> EgressDecision:
        """Validate scope, DNS answers, and safety for one target or redirect."""
        clean = str(target or "").strip()
        host = extract_target_host(clean)
        target_kind = "ip" if _is_ip_literal(host) else "hostname"
        if not clean or not host:
            return self._record(
                allowed=False,
                stage=stage,
                host=host,
                reason="Empty or invalid target hostname.",
                hop=hop,
                target_kind=target_kind,
            )

        scope_decision = self.scope_validator.evaluate_target(clean)
        if not scope_decision.allowed:
            return self._record(
                allowed=False,
                stage=stage,
                host=host,
                reason=scope_decision.reason,
                attempted_ip=host if target_kind == "ip" else "",
                hop=hop,
                target_kind=target_kind,
            )

        if host in _METADATA_HOSTNAMES:
            return self._record(
                allowed=False,
                stage=stage,
                host=host,
                reason="Target address blocked (cloud metadata hostname).",
                hop=hop,
                target_kind="hostname",
            )

        if target_kind == "ip":
            try:
                ip = ipaddress.ip_address(host)
            except ValueError:
                return self._record(
                    allowed=False,
                    stage=stage,
                    host=host,
                    reason="Target address is not a valid IP literal.",
                    hop=hop,
                    target_kind=target_kind,
                )
            excluded = _excluded_ip_reason(self.engagement, ip)
            if excluded:
                return self._record(
                    allowed=False,
                    stage=stage,
                    host=host,
                    reason=excluded,
                    attempted_ip=host,
                    addresses=(str(ip),),
                    hop=hop,
                    target_kind="ip",
                )
            blocked = scoped_address_block_reason(
                self.engagement, ip, direct_scope=True
            )
            if blocked:
                return self._record(
                    allowed=False,
                    stage=stage,
                    host=host,
                    reason=f"Target address blocked ({blocked}).",
                    attempted_ip=host,
                    addresses=(str(ip),),
                    hop=hop,
                    target_kind="ip",
                )
            return self._record(
                allowed=True,
                stage=stage,
                host=host,
                attempted_ip=host,
                addresses=(str(ip),),
                hop=hop,
                target_kind="ip",
            )

        addresses, resolution_error = self._resolve(host)
        if resolution_error:
            if resolution_error == "too many addresses":
                reason = (
                    f"DNS resolution returned too many addresses for '{host}' "
                    f"(max {self.max_addresses})."
                )
            else:
                reason = f"DNS resolution failed for '{host}': {resolution_error}."
            return self._record(
                allowed=False,
                stage=stage,
                host=host,
                reason=reason,
                addresses=addresses,
                hop=hop,
                target_kind="hostname",
            )

        for address in addresses:
            ip = ipaddress.ip_address(address)
            excluded = _excluded_ip_reason(self.engagement, ip)
            if excluded:
                return self._record(
                    allowed=False,
                    stage=stage,
                    host=host,
                    reason=f"Resolved address {address} rejected: {excluded}",
                    attempted_ip=address,
                    addresses=addresses,
                    hop=hop,
                    target_kind="hostname",
                )
            blocked = scoped_address_block_reason(self.engagement, ip)
            if blocked:
                return self._record(
                    allowed=False,
                    stage=stage,
                    host=host,
                    reason=(
                        f"Resolved address {address} blocked: "
                        f"Target address blocked ({blocked})."
                    ),
                    attempted_ip=address,
                    addresses=addresses,
                    hop=hop,
                    target_kind="hostname",
                )

        return self._record(
            allowed=True,
            stage=stage,
            host=host,
            addresses=addresses,
            hop=hop,
            target_kind="hostname",
        )

    def validate_or_raise(
        self,
        target: str,
        *,
        stage: str = "preflight",
        hop: int | None = None,
    ) -> EgressDecision:
        decision = self.evaluate_target(target, stage=stage, hop=hop)
        if not decision.allowed:
            if stage == "redirect":
                prefix = f"Redirect blocked at hop {hop}" if hop is not None else "Redirect blocked"
                raise EgressBlocked(
                    f"{prefix} for host '{decision.attempted_host}': {decision.reason}",
                    decision=decision,
                )
            raise EgressBlocked(
                f"Scope check failed for target host '{decision.attempted_host}': "
                f"{decision.reason}",
                decision=decision,
            )
        return decision


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False
