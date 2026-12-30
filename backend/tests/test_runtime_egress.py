"""Runtime network egress and redirect scope enforcement (#49)."""

import ipaddress
import json

import pytest
from apps.engagements.models import Engagement, ScopeRule
from apps.engagements.recon_scope import DnsResolutionError
from apps.events.models import Event
from apps.evidence.storage import LocalEvidenceStorage
from apps.executions.models import ToolInvocation
from apps.gitstore.catalog import LoadedArtifact
from django.contrib.auth import get_user_model
from runtime.tools.exceptions import ToolExecutionError, ToolPolicyViolation
from runtime.tools.executor import ToolExecutor, ToolInvocationRequest
from runtime.tools.mcp import McpHttpClient, McpToolResult
from runtime.tools.network_policy import (
    EgressBlocked,
    EgressPolicy,
    validate_proxy_configuration,
)
from runtime.tools.sandbox import DockerSandbox, SandboxResult

User = get_user_model()

_R = ScopeRule.RuleType
_K = ScopeRule.TargetKind

ALLOW = _R.ALLOW
EXCLUDE = _R.EXCLUDE
DOMAIN = _K.DOMAIN
CIDR = _K.CIDR


class FakeCatalog:
    def __init__(self, *tools):
        self._tools = {tool.artifact_id: tool for tool in tools}

    def load_tools(self):
        return self._tools


class StubSandbox:
    def __init__(self, result=None):
        self.result = result or SandboxResult(0, b"", b"", False)
        self.specs = []

    def run(self, spec):
        self.specs.append(spec)
        return self.result


def loaded(tool_id, data):
    return LoadedArtifact(
        artifact_id=tool_id,
        version=data["version"],
        relative_path=f"tools/{tool_id}.yaml",
        git_commit_hash="a" * 40,
        data=data,
    )


def make_engagement(rules, *, allowed_tools=None, slug="egress-test"):
    user = User.objects.create_user(username=f"user-{slug}")
    engagement = Engagement.objects.create(
        slug=slug,
        name=slug,
        status=Engagement.Status.ACTIVE,
        allowed_tools=allowed_tools
        or ["fake-cli", "fake-docker", "fake-docker-none", "fake-mcp", "fake-http"],
        created_by=user,
    )
    for rule_type, target_kind, pattern in rules:
        ScopeRule.objects.create(
            engagement=engagement,
            rule_type=rule_type,
            target_kind=target_kind,
            pattern=pattern,
            added_by=user,
        )
    return engagement


def cli_tool(tool_id="fake-cli", *, isolation="local", container_network="bridge"):
    data = {
        "id": tool_id,
        "version": "1.0.0",
        "name": "Fake CLI Tool",
        "kind": "cli",
        "description": "Deterministic test tool.",
        "requires_scope_check": True,
        "requires_approval": False,
        "execution": {
            "command": ["echo"],
            "allowed_args": [],
            "isolation": isolation,
            "env_allowlist": [],
            "timeout_seconds": 30,
            "max_output_bytes": 4096,
        },
    }
    if isolation == "docker":
        data["execution"].update(
            {
                "container_image": "fake/tool:latest",
                "container_network": container_network,
            }
        )
    return data


def mcp_manifest(tool_id, kind, *, url=None):
    execution = {
        "allowed_mcp_tools": ["fetch"],
        "arguments_schema": {
            "type": "object",
            "required": ["url"],
            "additionalProperties": False,
            "properties": {"url": {"type": "string", "pattern": "^https?://"}},
        },
        "scope_argument_paths": ["url"],
        "isolation": "local",
        "env_allowlist": [],
        "timeout_seconds": 30,
        "max_output_bytes": 4096,
    }
    if kind == "mcp_stdio":
        execution["command"] = ["fake-mcp-server"]
    else:
        execution["url"] = url or "http://inscope.example.local/mcp"
    return {
        "id": tool_id,
        "version": "1.0.0",
        "name": "Fake MCP Tool",
        "kind": kind,
        "description": "Deterministic test MCP tool.",
        "requires_scope_check": True,
        "requires_approval": False,
        "execution": execution,
    }


def set_resolver(monkeypatch, result):
    if callable(result):
        monkeypatch.setattr("apps.engagements.recon_scope.resolve_hostname", result)
    else:
        monkeypatch.setattr(
            "apps.engagements.recon_scope.resolve_hostname",
            lambda host: list(result),
        )


# --- EgressPolicy DNS/safety rules -----------------------------------------


def test_egress_policy_validates_all_ipv4_and_ipv6_dns_answers(db, monkeypatch):
    engagement = make_engagement(
        [(ALLOW, DOMAIN, "inscope.example.local")], slug="dns-all"
    )
    addresses = ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]
    set_resolver(monkeypatch, addresses)
    policy = EgressPolicy(engagement)
    target = "https://inscope.example.local/path?token=topsecret"

    decision = policy.evaluate_target(target)

    assert decision.allowed is True
    assert decision.resolved_addresses == tuple(addresses)
    assert decision.attempted_host == "inscope.example.local"
    assert "topsecret" not in json.dumps(policy.audit.to_dict())

    # Every answer must be safe: a mixed answer set is rejected as a whole.
    set_resolver(monkeypatch, ["93.184.216.34", "169.254.169.254"])
    policy = EgressPolicy(engagement)
    decision = policy.evaluate_target(target)
    assert decision.allowed is False
    assert decision.attempted_ip == "169.254.169.254"
    assert "Target address blocked" in decision.reason
    assert decision.resolved_addresses == ("93.184.216.34", "169.254.169.254")
    blocked = policy.audit.blocked_decisions()
    assert len(blocked) == 1
    assert blocked[0]["attempted_host"] == "inscope.example.local"
    assert blocked[0]["attempted_ip"] == "169.254.169.254"


@pytest.mark.parametrize(
    ("address", "reason_fragment"),
    [
        ("169.254.169.254", "link-local or cloud metadata address"),
        ("fd00:ec2::254", "link-local or cloud metadata address"),
        ("::ffff:169.254.169.254", "link-local or cloud metadata address"),
        ("100.100.100.200", "link-local or cloud metadata address"),
        ("fe80::1", "link-local or cloud metadata address"),
        ("127.0.0.1", "loopback address"),
        ("::1", "loopback address"),
        ("::ffff:127.0.0.1", "loopback address"),
        ("224.0.0.1", "multicast address"),
        ("0.0.0.0", "unspecified address"),
        ("10.0.0.5", "private address not explicitly authorized by CIDR scope"),
        ("192.168.1.10", "private address not explicitly authorized by CIDR scope"),
        ("fd12:3456::1", "private address not explicitly authorized by CIDR scope"),
    ],
)
def test_egress_policy_blocks_unsafe_and_private_dns_answers(
    db, monkeypatch, address, reason_fragment
):
    engagement = make_engagement(
        [(ALLOW, DOMAIN, "inscope.example.local")], slug="dns-blocked"
    )
    set_resolver(monkeypatch, [address])
    policy = EgressPolicy(engagement)

    decision = policy.evaluate_target("https://inscope.example.local/")

    assert decision.allowed is False
    assert reason_fragment in decision.reason
    assert decision.attempted_ip == str(ipaddress.ip_address(address))
    assert decision.target_kind == "hostname"


def test_egress_policy_allows_explicit_private_cidr_but_respects_excludes(
    db, monkeypatch
):
    engagement = make_engagement(
        [
            (ALLOW, DOMAIN, "private.example.local"),
            (ALLOW, CIDR, "10.0.0.0/24"),
        ],
        slug="private-allow",
    )
    set_resolver(monkeypatch, ["10.0.0.5"])
    policy = EgressPolicy(engagement)
    assert policy.evaluate_target("http://private.example.local/").allowed is True

    user = engagement.created_by
    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=EXCLUDE,
        target_kind=CIDR,
        pattern="10.0.0.5/32",
        added_by=user,
    )
    policy = EgressPolicy(engagement)
    decision = policy.evaluate_target("http://private.example.local/")
    assert decision.allowed is False
    assert "EXCLUDE rule 10.0.0.5/32" in decision.reason


def test_egress_policy_handles_ipv4_ipv6_cidr_scope_and_excludes(db, monkeypatch):
    engagement = make_engagement(
        [
            (ALLOW, CIDR, "93.184.216.0/24"),
            (ALLOW, CIDR, "2606:2800:220:1::/64"),
            (ALLOW, DOMAIN, "v6.example.local"),
        ],
        slug="cidr-rules",
    )
    ipv6 = "2606:2800:220:1:248:1893:25c8:1946"
    set_resolver(monkeypatch, [ipv6])
    policy = EgressPolicy(engagement)

    assert policy.evaluate_target("http://93.184.216.34/").allowed is True
    assert policy.evaluate_target(f"http://[{ipv6}]/").allowed is True
    assert policy.evaluate_target("https://v6.example.local/").allowed is True

    denied_ip = policy.evaluate_target("http://198.51.100.10/")
    assert denied_ip.allowed is False
    assert denied_ip.attempted_ip == "198.51.100.10"
    assert denied_ip.target_kind == "ip"

    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=EXCLUDE,
        target_kind=CIDR,
        pattern=f"{ipv6}/128",
        added_by=engagement.created_by,
    )
    policy = EgressPolicy(engagement)
    excluded_literal = policy.evaluate_target(f"http://[{ipv6}]/")
    assert excluded_literal.allowed is False
    assert "EXCLUDE rule" in excluded_literal.reason
    assert excluded_literal.attempted_ip == ipv6
    excluded_dns = policy.evaluate_target("https://v6.example.local/")
    assert excluded_dns.allowed is False
    assert "EXCLUDE rule" in excluded_dns.reason
    assert excluded_dns.attempted_ip == ipv6


def test_egress_policy_blocks_literals_metadata_and_resolution_failures(
    db, monkeypatch, settings
):
    engagement = make_engagement(
        [
            (ALLOW, CIDR, "0.0.0.0/0"),
            (ALLOW, CIDR, "::/0"),
            (ALLOW, DOMAIN, "metadata.google.internal"),
            (ALLOW, DOMAIN, "inscope.example.local"),
        ],
        slug="literal-block",
    )
    policy = EgressPolicy(engagement)

    for target, fragment in (
        ("http://169.254.169.254/latest/meta-data/", "Target address blocked"),
        ("http://[::1]:8080/", "Target address blocked"),
        ("http://[fe80::1]/", "Target address blocked"),
        ("http://metadata.google.internal/computeMetadata/v1/", "cloud metadata hostname"),
    ):
        decision = policy.evaluate_target(target)
        assert decision.allowed is False
        assert fragment in decision.reason

    # Resolution failures and malformed answers fail closed.
    def boom(host):
        raise DnsResolutionError("temporary failure")

    set_resolver(monkeypatch, boom)
    decision = policy.evaluate_target("https://inscope.example.local/")
    assert decision.allowed is False
    assert "DNS resolution failed" in decision.reason
    assert "temporary failure" in decision.reason

    set_resolver(monkeypatch, ["not-an-ip"])
    decision = policy.evaluate_target("https://inscope.example.local/")
    assert decision.allowed is False
    assert "resolver returned an invalid address" in decision.reason

    settings.METIS_EGRESS_MAX_RESOLVED_ADDRESSES = 2
    set_resolver(monkeypatch, ["93.184.216.34", "93.184.216.35", "93.184.216.36"])
    policy = EgressPolicy(engagement)
    decision = policy.evaluate_target("https://inscope.example.local/")
    assert decision.allowed is False
    assert "too many addresses" in decision.reason
    assert len(decision.resolved_addresses) == 2


# --- Executor preflight, audit, events, no bypass --------------------------


def test_cli_blocked_before_sandbox_with_sanitized_audit_and_event(
    db, monkeypatch, settings, tmp_path
):
    settings.METIS_EVIDENCE_DIR = tmp_path / "evidence"
    engagement = make_engagement(
        [(ALLOW, DOMAIN, "inscope.example.local")],
        allowed_tools=["fake-cli"],
        slug="cli-blocked",
    )
    set_resolver(monkeypatch, ["169.254.169.254"])
    sandbox = StubSandbox()
    executor = ToolExecutor(
        engagement,
        catalog=FakeCatalog(loaded("fake-cli", cli_tool())),
        evidence_storage=LocalEvidenceStorage(tmp_path / "evidence"),
    )
    executor.local_sandbox = sandbox

    with pytest.raises(ToolPolicyViolation, match="Target address blocked"):
        executor.execute(
            ToolInvocationRequest(
                tool_id="fake-cli",
                targets=["https://inscope.example.local/?token=topsecret"],
            )
        )

    assert sandbox.specs == []
    invocation = ToolInvocation.objects.latest("started_at")
    assert invocation.status == ToolInvocation.Status.BLOCKED
    assert "topsecret" not in invocation.error_message
    decisions = invocation.egress_audit["decisions"]
    blocked = [item for item in decisions if not item["allowed"]]
    assert blocked == [
        {
            "allowed": False,
            "stage": "preflight",
            "attempted_host": "inscope.example.local",
            "attempted_ip": "169.254.169.254",
            "resolved_addresses": ["169.254.169.254"],
            "reason": (
                "Resolved address 169.254.169.254 blocked: "
                "Target address blocked (link-local or cloud metadata address)."
            ),
            "target_kind": "hostname",
        }
    ]
    assert "topsecret" not in json.dumps(invocation.egress_audit)

    event = Event.objects.get(
        engagement=engagement, event_type="tool.egress.blocked"
    )
    assert event.payload["tool_id"] == "fake-cli"
    assert event.payload["target_hosts"] == ["inscope.example.local"]
    assert event.payload["decisions"] == decisions
    assert "topsecret" not in json.dumps(event.payload)


def test_docker_tool_blocked_before_container_with_audit(db, monkeypatch):
    engagement = make_engagement(
        [(ALLOW, DOMAIN, "inscope.example.local")],
        allowed_tools=["fake-docker"],
        slug="docker-blocked",
    )
    set_resolver(monkeypatch, ["127.0.0.1"])
    docker = StubSandbox()
    local = StubSandbox()
    executor = ToolExecutor(
        engagement,
        catalog=FakeCatalog(
            loaded("fake-docker", cli_tool("fake-docker", isolation="docker"))
        ),
    )
    executor.docker_sandbox = docker
    executor.local_sandbox = local

    with pytest.raises(ToolPolicyViolation, match="Target address blocked"):
        executor.execute(
            ToolInvocationRequest(tool_id="fake-docker", targets=["inscope.example.local"])
        )

    assert docker.specs == []
    assert local.specs == []
    invocation = ToolInvocation.objects.latest("started_at")
    assert invocation.status == ToolInvocation.Status.BLOCKED
    blocked = [
        item
        for item in invocation.egress_audit["decisions"]
        if not item["allowed"]
    ]
    assert blocked[0]["attempted_host"] == "inscope.example.local"
    assert blocked[0]["attempted_ip"] == "127.0.0.1"
    assert "loopback address" in blocked[0]["reason"]


def test_mcp_stdio_scope_argument_blocked_cannot_be_bypassed_by_model_arguments(
    db, monkeypatch, tmp_path, settings
):
    settings.METIS_EVIDENCE_DIR = tmp_path / "evidence"
    engagement = make_engagement(
        [(ALLOW, DOMAIN, "inscope.example.local")],
        allowed_tools=["fake-mcp"],
        slug="stdio-blocked",
    )
    set_resolver(monkeypatch, ["169.254.169.254"])
    calls = []
    monkeypatch.setattr(
        "runtime.tools.executor.call_mcp_tool",
        lambda **kwargs: calls.append(kwargs)
        or McpToolResult(text="should-not-run", is_error=False, raw={}),
    )
    executor = ToolExecutor(
        engagement,
        catalog=FakeCatalog(loaded("fake-mcp", mcp_manifest("fake-mcp", "mcp_stdio"))),
        evidence_storage=LocalEvidenceStorage(tmp_path / "evidence"),
    )

    with pytest.raises(ToolPolicyViolation, match="Target address blocked"):
        executor.execute(
            ToolInvocationRequest(
                tool_id="fake-mcp",
                targets=[],
                mcp_tool_name="fetch",
                mcp_arguments={
                    "url": "https://inscope.example.local/?token=topsecret"
                },
            )
        )
    assert calls == []
    first_blocked = ToolInvocation.objects.latest("started_at")
    assert first_blocked.status == ToolInvocation.Status.BLOCKED
    assert "topsecret" not in first_blocked.error_message
    assert "topsecret" not in json.dumps(first_blocked.egress_audit)
    first_decision = first_blocked.egress_audit["decisions"][-1]
    assert first_decision["attempted_host"] == "inscope.example.local"
    assert first_decision["attempted_ip"] == "169.254.169.254"
    assert first_decision["allowed"] is False

    # An out-of-scope argument URL is rejected too, regardless of a valid target.
    set_resolver(monkeypatch, ["93.184.216.34"])
    with pytest.raises(ToolPolicyViolation, match="Scope check failed"):
        executor.execute(
            ToolInvocationRequest(
                tool_id="fake-mcp",
                targets=["https://inscope.example.local"],
                mcp_tool_name="fetch",
                mcp_arguments={"url": "https://evil.example.net/"},
            )
        )
    assert calls == []

    invocation = ToolInvocation.objects.latest("started_at")
    assert invocation.status == ToolInvocation.Status.BLOCKED
    assert invocation.egress_audit["decisions"][-1]["allowed"] is False
    assert Event.objects.filter(
        engagement=engagement, event_type="tool.egress.blocked"
    ).exists()


def test_allowed_in_scope_mcp_stdio_and_cli_still_work(db, monkeypatch, tmp_path, settings):
    settings.METIS_EVIDENCE_DIR = tmp_path / "evidence"
    engagement = make_engagement(
        [(ALLOW, DOMAIN, "inscope.example.local")],
        allowed_tools=["fake-cli", "fake-mcp"],
        slug="allowed-work",
    )
    set_resolver(
        monkeypatch, ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]
    )
    mcp_calls = []
    monkeypatch.setattr(
        "runtime.tools.executor.call_mcp_tool",
        lambda **kwargs: mcp_calls.append(kwargs)
        or McpToolResult(text="mcp-output", is_error=False, raw={}),
    )
    sandbox = StubSandbox(SandboxResult(0, b"cli-output", b"", False))
    executor = ToolExecutor(
        engagement,
        catalog=FakeCatalog(
            loaded("fake-cli", cli_tool()),
            loaded("fake-mcp", mcp_manifest("fake-mcp", "mcp_stdio")),
        ),
        evidence_storage=LocalEvidenceStorage(tmp_path / "evidence"),
    )
    executor.local_sandbox = sandbox

    cli_result = executor.execute(
        ToolInvocationRequest(tool_id="fake-cli", targets=["inscope.example.local"])
    )
    assert cli_result.stdout == "cli-output"
    assert sandbox.specs[0].command[-1] == "inscope.example.local"
    cli_invocation = ToolInvocation.objects.get(pk=cli_result.invocation_id)
    assert cli_invocation.status == ToolInvocation.Status.SUCCEEDED
    assert cli_invocation.egress_audit["decisions"][-1]["allowed"] is True
    assert cli_invocation.egress_audit["decisions"][-1][
        "resolved_addresses"
    ] == ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]

    mcp_result = executor.execute(
        ToolInvocationRequest(
            tool_id="fake-mcp",
            targets=[],
            mcp_tool_name="fetch",
            mcp_arguments={"url": "https://inscope.example.local/path"},
        )
    )
    assert mcp_result.stdout == "mcp-output"
    assert len(mcp_calls) == 1
    mcp_invocation = ToolInvocation.objects.get(pk=mcp_result.invocation_id)
    assert mcp_invocation.status == ToolInvocation.Status.SUCCEEDED
    assert mcp_invocation.egress_audit["decisions"][-1]["allowed"] is True
    assert not Event.objects.filter(
        engagement=engagement, event_type="tool.egress.blocked"
    ).exists()


# --- MCP HTTP redirects, hop caps, DNS pinning -----------------------------


def _mcp_http_tool(tool_id="fake-http", url="http://inscope.example.local/mcp"):
    return mcp_manifest(tool_id, "mcp_http", url=url)


def _initialize_message(payload):
    return {
        "jsonrpc": "2.0",
        "id": payload["id"],
        "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "fake-http", "version": "1.0.0"},
        },
    }


def test_mcp_http_revalidates_and_allows_in_scope_redirect_without_rebinding(
    db, monkeypatch
):
    engagement = make_engagement(
        [
            (ALLOW, DOMAIN, "inscope.example.local"),
            (ALLOW, DOMAIN, "other.example.local"),
        ],
        slug="http-redirect-ok",
    )

    def resolver(host):
        if host == "other.example.local":
            return ["93.184.216.35"]
        return ["93.184.216.34"]

    set_resolver(monkeypatch, resolver)
    policy = EgressPolicy(engagement)
    calls = []
    client = McpHttpClient(
        url="http://inscope.example.local/mcp",
        timeout_seconds=5,
        max_output_bytes=4096,
        egress_policy=policy,
    )

    def fake_send(url, payload, *, pinned_ip):
        calls.append((url, payload.get("method"), pinned_ip))
        if url.startswith("http://inscope.example.local/"):
            return 302, {"location": "http://other.example.local/mcp"}, b""
        method = payload.get("method")
        if method == "initialize":
            body = json.dumps(_initialize_message(payload)).encode()
            return 200, {"content-type": "application/json"}, body
        if method == "notifications/initialized":
            return 202, {}, b""
        arguments = payload["params"]["arguments"]
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": payload["id"],
                "result": {
                    "content": [
                        {"type": "text", "text": "fetched " + arguments["url"]}
                    ],
                    "isError": False,
                },
            }
        ).encode()
        return 200, {"content-type": "application/json"}, body

    monkeypatch.setattr(client, "_send", fake_send)

    result = client.call_tool("fetch", {"url": "https://inscope.example.local/page"})

    assert result.text == "fetched https://inscope.example.local/page"
    assert calls
    for url, _method, pinned_ip in calls:
        if url.startswith("http://inscope.example.local/"):
            assert pinned_ip == "93.184.216.34"
        else:
            assert url.startswith("http://other.example.local/")
            assert pinned_ip == "93.184.216.35"
    redirect_decisions = [
        item for item in policy.audit.decisions if item["stage"] == "redirect"
    ]
    assert redirect_decisions
    assert all(item["allowed"] for item in redirect_decisions)
    assert redirect_decisions[0]["redirect_hop"] == 1
    assert redirect_decisions[0]["attempted_host"] == "other.example.local"
    assert redirect_decisions[0]["resolved_addresses"] == ["93.184.216.35"]


@pytest.mark.parametrize(
    ("location", "reason_fragment", "blocked_host"),
    [
        ("http://evil.example.net/steal", "did not match any ALLOW rule", "evil.example.net"),
        (
            "http://169.254.169.254/latest/meta-data/",
            "Target address blocked",
            "169.254.169.254",
        ),
        ("file:///etc/passwd", "not an http(s) URL", ""),
    ],
)
def test_mcp_http_blocks_out_of_scope_metadata_and_non_http_redirects(
    db, monkeypatch, location, reason_fragment, blocked_host
):
    engagement = make_engagement(
        [
            (ALLOW, DOMAIN, "inscope.example.local"),
            (ALLOW, CIDR, "0.0.0.0/0"),
            (ALLOW, CIDR, "::/0"),
        ],
        slug="http-redirect-blocked",
    )
    set_resolver(monkeypatch, ["93.184.216.34"])
    policy = EgressPolicy(engagement)
    calls = []
    client = McpHttpClient(
        url="http://inscope.example.local/mcp",
        timeout_seconds=5,
        max_output_bytes=4096,
        egress_policy=policy,
    )

    def fake_send(url, payload, *, pinned_ip):
        calls.append((url, pinned_ip))
        return 302, {"location": location}, b""

    monkeypatch.setattr(client, "_send", fake_send)

    with pytest.raises(EgressBlocked, match="Redirect blocked at hop 1") as excinfo:
        client.call_tool("fetch", {"url": "https://inscope.example.local/page"})

    assert reason_fragment in str(excinfo.value)
    assert len(calls) == 1
    assert calls[0][0] == "http://inscope.example.local/mcp"
    assert calls[0][1] == "93.184.216.34"
    blocked = policy.audit.blocked_decisions()
    assert len(blocked) == 1
    assert blocked[0]["stage"] == "redirect"
    assert blocked[0]["redirect_hop"] == 1
    assert blocked[0]["attempted_host"] == blocked_host
    assert reason_fragment in blocked[0]["reason"]
    if blocked_host == "169.254.169.254":
        assert blocked[0]["attempted_ip"] == "169.254.169.254"
        assert blocked[0]["resolved_addresses"] == ["169.254.169.254"]
        assert blocked[0]["target_kind"] == "ip"


def test_mcp_http_caps_redirect_hops_and_audits_blocked_hop(db, monkeypatch, settings):
    engagement = make_engagement(
        [(ALLOW, DOMAIN, "inscope.example.local")], slug="http-hop-cap"
    )
    set_resolver(monkeypatch, ["93.184.216.34"])
    settings.METIS_EGRESS_MAX_REDIRECTS = 2
    policy = EgressPolicy(engagement)
    client = McpHttpClient(
        url="http://inscope.example.local/mcp",
        timeout_seconds=5,
        max_output_bytes=4096,
        egress_policy=policy,
    )
    assert client.max_redirects == 2
    calls = []

    def fake_send(url, payload, *, pinned_ip):
        calls.append(url)
        return 302, {"location": f"/hop-{len(calls)}"}, b""

    monkeypatch.setattr(client, "_send", fake_send)

    with pytest.raises(EgressBlocked, match="Redirect hop limit exceeded"):
        client.call_tool("fetch", {"url": "https://inscope.example.local/page"})

    assert len(calls) == 3
    blocked = policy.audit.blocked_decisions()
    assert len(blocked) == 1
    assert blocked[0]["stage"] == "redirect"
    assert blocked[0]["redirect_hop"] == 3
    assert "Redirect hop limit exceeded (max 2)" in blocked[0]["reason"]
    assert blocked[0]["attempted_host"] == "inscope.example.local"


def test_mcp_http_connects_to_pinned_ip_for_http_and_https(monkeypatch):
    attempts = []

    def fake_create_connection(address, timeout=None, source_address=None):
        attempts.append(address)
        raise OSError("connection intentionally aborted for test")

    monkeypatch.setattr("runtime.tools.mcp.socket.create_connection", fake_create_connection)
    client = McpHttpClient(
        url="http://rebind.example.local/mcp",
        timeout_seconds=1,
        max_output_bytes=1024,
    )
    payload = {"jsonrpc": "2.0", "method": "initialize", "id": 1}

    with pytest.raises(ToolExecutionError, match="MCP HTTP transport failed"):
        client._send(
            "http://rebind.example.local/mcp",
            payload,
            pinned_ip="93.184.216.34",
        )
    with pytest.raises(ToolExecutionError, match="MCP HTTP transport failed"):
        client._send(
            "https://rebind.example.local/mcp",
            payload,
            pinned_ip="93.184.216.35",
        )
    assert attempts == [("93.184.216.34", 80), ("93.184.216.35", 443)]


def test_executor_mcp_http_blocked_redirect_audited_and_allowed_call_works(
    db, monkeypatch, tmp_path, settings
):
    settings.METIS_EVIDENCE_DIR = tmp_path / "evidence"
    engagement = make_engagement(
        [
            (ALLOW, DOMAIN, "inscope.example.local"),
            (ALLOW, CIDR, "0.0.0.0/0"),
            (ALLOW, CIDR, "::/0"),
        ],
        allowed_tools=["fake-http"],
        slug="http-executor",
    )
    set_resolver(monkeypatch, ["93.184.216.34"])
    executor = ToolExecutor(
        engagement,
        catalog=FakeCatalog(
            loaded("fake-http", _mcp_http_tool("fake-http"))
        ),
        evidence_storage=LocalEvidenceStorage(tmp_path / "evidence"),
    )
    request = ToolInvocationRequest(
        tool_id="fake-http",
        targets=[],
        mcp_tool_name="fetch",
        mcp_arguments={"url": "https://inscope.example.local/page"},
    )

    def redirect_to_metadata(self, url, payload, *, pinned_ip):
        return 302, {"location": "http://169.254.169.254/latest/meta-data/"}, b""

    monkeypatch.setattr("runtime.tools.mcp.McpHttpClient._send", redirect_to_metadata)
    with pytest.raises(ToolPolicyViolation, match="Redirect blocked at hop 1"):
        executor.execute(request)

    blocked = ToolInvocation.objects.latest("started_at")
    assert blocked.status == ToolInvocation.Status.BLOCKED
    decisions = blocked.egress_audit["decisions"]
    blocked_decisions = [item for item in decisions if not item["allowed"]]
    assert len(blocked_decisions) == 1
    assert blocked_decisions[0]["stage"] == "redirect"
    assert blocked_decisions[0]["redirect_hop"] == 1
    assert blocked_decisions[0]["attempted_host"] == "169.254.169.254"
    assert blocked_decisions[0]["attempted_ip"] == "169.254.169.254"
    assert Event.objects.filter(
        engagement=engagement, event_type="tool.egress.blocked"
    ).exists()

    def allowed_send(self, url, payload, *, pinned_ip):
        assert pinned_ip == "93.184.216.34"
        method = payload.get("method")
        if method == "initialize":
            body = json.dumps(_initialize_message(payload)).encode()
            return 200, {"content-type": "application/json"}, body
        if method == "notifications/initialized":
            return 202, {}, b""
        arguments = payload["params"]["arguments"]
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": payload["id"],
                "result": {
                    "content": [
                        {"type": "text", "text": "fetched " + arguments["url"]}
                    ],
                    "isError": False,
                },
            }
        ).encode()
        return 200, {"content-type": "application/json"}, body

    monkeypatch.setattr("runtime.tools.mcp.McpHttpClient._send", allowed_send)
    result = executor.execute(request)
    assert result.stdout == "fetched https://inscope.example.local/page"
    invocation = ToolInvocation.objects.get(pk=result.invocation_id)
    assert invocation.status == ToolInvocation.Status.SUCCEEDED
    assert all(
        item["allowed"] for item in invocation.egress_audit["decisions"]
    )
    assert "169.254.169.254" not in json.dumps(invocation.egress_audit)


# --- Deployment proxy / Docker network configuration -----------------------


def test_proxy_configuration_injected_into_cli_docker_and_mcp_env(
    db, tmp_path, settings, monkeypatch
):
    settings.METIS_EVIDENCE_DIR = tmp_path / "evidence"
    settings.METIS_EGRESS_PROXY_URL = "http://127.0.0.1:3128"
    engagement = make_engagement(
        [(ALLOW, DOMAIN, "inscope.example.local")],
        allowed_tools=["fake-cli", "fake-docker"],
        slug="proxy-env",
    )
    set_resolver(monkeypatch, ["93.184.216.34"])
    storage = LocalEvidenceStorage(tmp_path / "evidence")

    local = StubSandbox()
    executor = ToolExecutor(
        engagement,
        catalog=FakeCatalog(loaded("fake-cli", cli_tool())),
        evidence_storage=storage,
    )
    executor.local_sandbox = local
    executor.execute(
        ToolInvocationRequest(tool_id="fake-cli", targets=["inscope.example.local"])
    )
    for key in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ):
        assert local.specs[0].env[key] == "http://127.0.0.1:3128"

    docker = StubSandbox()
    docker_executor = ToolExecutor(
        engagement,
        catalog=FakeCatalog(
            loaded("fake-docker", cli_tool("fake-docker", isolation="docker"))
        ),
        evidence_storage=storage,
    )
    docker_executor.docker_sandbox = docker
    docker_executor.execute(
        ToolInvocationRequest(tool_id="fake-docker", targets=["inscope.example.local"])
    )
    spec = docker.specs[0]
    assert spec.container_network == "bridge"
    assert spec.env["HTTPS_PROXY"] == "http://127.0.0.1:3128"
    command = DockerSandbox("docker").build_command(spec)
    assert "--network=bridge" in command
    env_keys = [command[i + 1] for i, item in enumerate(command) if item == "-e"]
    assert "HTTP_PROXY" in env_keys and "HTTPS_PROXY" in env_keys
    # Proxy env values are passed from env, not embedded in container argv.
    assert "http://127.0.0.1:3128" not in command


def test_docker_network_override_and_proxy_required_fail_closed(
    db, tmp_path, settings, monkeypatch
):
    settings.METIS_EVIDENCE_DIR = tmp_path / "evidence"
    engagement = make_engagement(
        [(ALLOW, DOMAIN, "inscope.example.local")],
        allowed_tools=["fake-cli", "fake-docker", "fake-docker-none"],
        slug="egress-config",
    )
    set_resolver(monkeypatch, ["93.184.216.34"])
    storage = LocalEvidenceStorage(tmp_path / "evidence")

    settings.METIS_EGRESS_DOCKER_NETWORK = "metis-egress-only"
    docker = StubSandbox()
    executor = ToolExecutor(
        engagement,
        catalog=FakeCatalog(
            loaded("fake-cli", cli_tool()),
            loaded("fake-docker", cli_tool("fake-docker", isolation="docker")),
            loaded(
                "fake-docker-none",
                cli_tool(
                    "fake-docker-none",
                    isolation="docker",
                    container_network="none",
                ),
            ),
        ),
        evidence_storage=storage,
    )
    executor.docker_sandbox = docker
    executor.local_sandbox = StubSandbox()
    executor.execute(
        ToolInvocationRequest(tool_id="fake-docker", targets=["inscope.example.local"])
    )
    assert docker.specs[0].container_network == "metis-egress-only"

    settings.METIS_EGRESS_PROXY_REQUIRED = True
    with pytest.raises(ToolPolicyViolation, match="Egress configuration blocked"):
        executor.execute(
            ToolInvocationRequest(tool_id="fake-cli", targets=["inscope.example.local"])
        )
    assert len(docker.specs) == 1
    blocked = ToolInvocation.objects.latest("started_at")
    assert blocked.status == ToolInvocation.Status.BLOCKED
    config_decisions = [
        item
        for item in blocked.egress_audit["decisions"]
        if item["stage"] == "configuration"
    ]
    assert config_decisions
    assert config_decisions[0]["target_kind"] == "configuration"
    assert config_decisions[0]["allowed"] is False
    assert "Controlled egress proxy is required" in config_decisions[0]["reason"]
    assert Event.objects.filter(
        engagement=engagement, event_type="tool.egress.blocked"
    ).exists()

    # Network-none Docker sandboxes have no egress and are exempt.
    settings.METIS_EGRESS_DOCKER_NETWORK = ""
    result = executor.execute(
        ToolInvocationRequest(
            tool_id="fake-docker-none", targets=["inscope.example.local"]
        )
    )
    assert result.exit_code == 0
    assert docker.specs[-1].container_network == "none"

    settings.METIS_EGRESS_PROXY_URL = "http://127.0.0.1:3128"
    result = executor.execute(
        ToolInvocationRequest(tool_id="fake-cli", targets=["inscope.example.local"])
    )
    assert result.exit_code == 0


def test_invalid_proxy_configuration_fails_closed_with_audit(
    db, monkeypatch, settings, tmp_path
):
    settings.METIS_EVIDENCE_DIR = tmp_path / "evidence"
    settings.METIS_EGRESS_PROXY_URL = "ftp://proxy.example.local:21"
    engagement = make_engagement(
        [(ALLOW, DOMAIN, "inscope.example.local")],
        allowed_tools=["fake-cli"],
        slug="proxy-invalid",
    )
    set_resolver(monkeypatch, ["93.184.216.34"])
    sandbox = StubSandbox()
    executor = ToolExecutor(
        engagement,
        catalog=FakeCatalog(loaded("fake-cli", cli_tool())),
        evidence_storage=LocalEvidenceStorage(tmp_path / "evidence"),
    )
    executor.local_sandbox = sandbox

    with pytest.raises(ToolPolicyViolation, match="Egress configuration blocked"):
        executor.execute(
            ToolInvocationRequest(tool_id="fake-cli", targets=["inscope.example.local"])
        )
    assert sandbox.specs == []
    invocation = ToolInvocation.objects.latest("started_at")
    assert invocation.status == ToolInvocation.Status.BLOCKED
    decision = invocation.egress_audit["decisions"][-1]
    assert decision["stage"] == "configuration"
    assert "must use http(s)" in decision["reason"]

    settings.METIS_EGRESS_PROXY_URL = "http://proxy.example.local:notaport"
    _url, error = validate_proxy_configuration()
    assert "invalid port" in error
    settings.METIS_EGRESS_PROXY_URL = "http://"
    _url, error = validate_proxy_configuration()
    assert "hostname" in error
