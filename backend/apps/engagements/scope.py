import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse

from .models import Engagement, ScopeRule

# Targets are appended to tool command lines as positional arguments. Reject
# whitespace/control characters and leading dashes so a target can never be
# interpreted as an additional flag or as multiple command-line tokens.
_UNSAFE_TARGET_CHARS = re.compile(r"[\x00-\x20\x7f]")



@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reason: str
    matched_rule_id: str | None = None


def _extract_host(target: str) -> str:
    raw = target.strip()
    if "://" in raw:
        parsed = urlparse(raw)
        return (parsed.hostname or "").lower().rstrip(".")
    # Strip optional port or path if given without scheme. IPv6 literals are
    # recognized before splitting on ':' so the address is not truncated.
    host_part = raw.split("/", 1)[0]
    if host_part.startswith("["):
        host_part = host_part[1:].split("]", 1)[0]
    else:
        try:
            ipaddress.ip_address(host_part)
        except ValueError:
            host_part = host_part.split(":", 1)[0]
    return host_part.lower().rstrip(".")


def _matches_domain(target_host: str, pattern: str) -> bool:
    clean_pattern = pattern.strip().lower().rstrip(".")
    if not target_host or not clean_pattern:
        return False
    if clean_pattern.startswith("*."):
        base_domain = clean_pattern[2:]
        return target_host.endswith(f".{base_domain}") and len(target_host) > len(base_domain) + 1
    return target_host == clean_pattern


def _matches_cidr(target_host: str, pattern: str) -> bool:
    try:
        target_ip = ipaddress.ip_address(target_host)
        network = ipaddress.ip_network(pattern.strip(), strict=False)
    except ValueError:
        return False
    return target_ip in network


def _matches_url_prefix(target: str, pattern: str) -> bool:
    clean_target = target.strip()
    clean_pattern = pattern.strip()
    if not clean_target.startswith(("http://", "https://")) or not clean_pattern.startswith(("http://", "https://")):
        return False
    return clean_target == clean_pattern or clean_target.startswith(clean_pattern.rstrip("/") + "/") or (
        clean_pattern.endswith("/") and clean_target.startswith(clean_pattern)
    )


def _rule_matches(target: str, target_host: str, rule: ScopeRule) -> bool:
    if rule.target_kind == ScopeRule.TargetKind.DOMAIN:
        return _matches_domain(target_host, rule.pattern)
    if rule.target_kind == ScopeRule.TargetKind.CIDR:
        return _matches_cidr(target_host, rule.pattern)
    if rule.target_kind == ScopeRule.TargetKind.URL_PREFIX:
        return _matches_url_prefix(target, rule.pattern)
    return False


class ScopeValidator:
    """Deterministic scope enforcement for targets, tools, and MCP calls."""

    def __init__(self, engagement: Engagement) -> None:
        self.engagement = engagement

    def evaluate_target(self, target: str) -> ScopeDecision:
        clean_target = target.strip()
        if not clean_target:
            return ScopeDecision(allowed=False, reason="Empty target is out of scope.")

        if clean_target.startswith("-"):
            return ScopeDecision(
                allowed=False,
                reason="Target may not begin with '-' (flags are not targets).",
            )
        if _UNSAFE_TARGET_CHARS.search(clean_target):
            return ScopeDecision(
                allowed=False,
                reason="Target contains whitespace or control characters.",
            )

        if self.engagement.status != Engagement.Status.ACTIVE:
            return ScopeDecision(
                allowed=False,
                reason=f"Engagement '{self.engagement.slug}' is not ACTIVE (status={self.engagement.status}).",
            )

        rules = list(self.engagement.scope_rules.all())
        target_host = _extract_host(clean_target)

        # 1. Explicit EXCLUDE rules always win
        for rule in rules:
            if rule.rule_type == ScopeRule.RuleType.EXCLUDE and _rule_matches(clean_target, target_host, rule):
                return ScopeDecision(
                    allowed=False,
                    reason=f"Target matched EXCLUDE rule ({rule.target_kind}: {rule.pattern}).",
                    matched_rule_id=str(rule.id),
                )

        # 2. Must match at least one ALLOW rule
        for rule in rules:
            if rule.rule_type == ScopeRule.RuleType.ALLOW and _rule_matches(clean_target, target_host, rule):
                return ScopeDecision(
                    allowed=True,
                    reason=f"Target matched ALLOW rule ({rule.target_kind}: {rule.pattern}).",
                    matched_rule_id=str(rule.id),
                )

        # 3. Default deny
        return ScopeDecision(
            allowed=False,
            reason="Target did not match any ALLOW rule (blocked by default).",
        )

    def is_tool_allowed(self, tool_name: str) -> bool:
        return tool_name in (self.engagement.allowed_tools or [])

