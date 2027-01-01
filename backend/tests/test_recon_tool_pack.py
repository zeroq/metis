"""Recon tool pack coverage (#57): manifests, adapters/parsers, policy, evidence.

All tests use fake sandboxes, local fixture processes, or seeded tool outputs.
No external intrusive scans or network calls are performed.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import re
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
from apps.agents.models import AgentMessage, AgentRun
from apps.approvals import services as approval_services
from apps.approvals.models import ApprovalRequest
from apps.engagements.models import Engagement, ScopeRule
from apps.events.models import Event
from apps.evidence.models import EvidenceArtifact
from apps.evidence.storage import LocalEvidenceStorage
from apps.executions.models import ToolInvocation
from apps.gitstore.catalog import CatalogRegistry, LoadedArtifact
from apps.targets.models import Endpoint, Target
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from runtime.providers.base import (
    CompletionResponse,
    ProviderCapabilities,
    ProviderInfo,
    ProviderRole,
    ToolCall,
    Usage,
)
from runtime.tools.exceptions import ToolPolicyViolation, ToolTimeoutError
from runtime.tools.executor import ToolExecutor, ToolInvocationRequest
from runtime.tools.network_policy import extract_target_host
from runtime.tools.recon_normalize import PARSER_VERSION, normalize_tool_output
from runtime.tools.sandbox import SandboxResult, SandboxSpec
from runtime.worker import Worker

User = get_user_model()

RECON_TOOLS = [
    "dns.lookup",
    "subdomain.discover",
    "nmap",
    "nmap.service",
    "tls.inspect",
    "httpx",
    "http.surface",
    "mcp.fetch",
]


class _FakeScope:
    def __init__(self, allowed=None):
        self.allowed = set(allowed or [])

    def evaluate_target(self, target):
        host = extract_target_host(target)
        ok = True if self.allowed == {"*"} else host in self.allowed
        return SimpleNamespace(allowed=ok, reason="fixture scope")


class _RecordingSandbox:
    def __init__(self, outputs=None, *, error=None):
        self.outputs = outputs or {}
        self.error = error
        self.specs: list[SandboxSpec] = []

    def run(self, spec):
        self.specs.append(spec)
        if self.error is not None:
            raise self.error
        key = spec.command[0]
        value = self.outputs.get(key, SandboxResult(0, b'{"ok":true}', b"", False))
        if callable(value):
            return value(spec)
        return value


@pytest.fixture
def people(db):
    return {"lead": User.objects.create_user(username="recon-lead", password="pw")}


def _make_engagement(
    people,
    *,
    slug="recon-pack",
    allowed_tools=None,
    policy=None,
    cidr_rules=(),
):
    engagement = Engagement.objects.create(
        slug=slug,
        name="Recon Pack Engagement",
        status=Engagement.Status.ACTIVE,
        allowed_tools=allowed_tools if allowed_tools is not None else list(RECON_TOOLS),
        created_by=people["lead"],
    )
    if policy is not None:
        engagement.execution_policy = {
            **engagement.execution_policy,
            **policy,
        }
        engagement.save(update_fields=["execution_policy"])
    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.DOMAIN,
        pattern="inscope.example.local",
        added_by=people["lead"],
    )
    for cidr in cidr_rules:
        ScopeRule.objects.create(
            engagement=engagement,
            rule_type=ScopeRule.RuleType.ALLOW,
            target_kind=ScopeRule.TargetKind.CIDR,
            pattern=cidr,
            added_by=people["lead"],
        )
    return engagement


# --------------------------------------------------------------- manifests


def test_recon_manifests_are_bounded_versioned_and_isolated():
    tools = CatalogRegistry().load_tools()
    expected = {
        "dns.lookup": "recon-dns",
        "subdomain.discover": "recon-subdomains",
        "nmap": "nmap",
        "nmap.service": "nmap",
        "tls.inspect": "recon-tls",
        "httpx": "httpx",
        "http.surface": "recon-http",
    }
    for tool_id, executable in expected.items():
        spec = tools[tool_id].data
        execution = spec["execution"]
        assert spec["requires_scope_check"] is True
        assert re.fullmatch(r"\d+\.\d+\.\d+", spec["version"])
        assert execution["isolation"] == "docker"
        assert execution["container_image"] == ADAPTER_IMAGES[tool_id]
        assert execution["container_network"] == "bridge"
        assert 1 <= execution["timeout_seconds"] <= 300
        assert 1024 <= execution["max_output_bytes"] <= 2_097_152
        assert execution["command"][0] == executable
        assert "sh" not in execution["command"][0]
        assert execution["env_allowlist"] == []

    assert tools["subdomain.discover"].data["requires_approval"] is True
    assert tools["nmap.service"].data["requires_approval"] is True
    assert tools["nmap"].data["requires_approval"] is False
    nmap_command = tools["nmap"].data["execution"]["command"]
    assert "-sT" in nmap_command and "-sV" in nmap_command
    assert "--version-light" in nmap_command
    assert "--top-ports" in nmap_command and "100" in nmap_command
    assert tools["nmap"].data["execution"]["allowed_args"] == []
    http_command = tools["http.surface"].data["execution"]["command"]
    assert "--safe-paths" in http_command
    assert "-max-redirects" in tools["httpx"].data["execution"]["command"]
    assert "3" in tools["httpx"].data["execution"]["command"]
    httpx_flags = {
        entry["flag"]: entry["value"]
        for entry in tools["httpx"].data["execution"]["allowed_args"]
    }
    assert set(httpx_flags) == {"-rate-limit", "-threads", "-timeout"}
    assert httpx_flags["-rate-limit"]["maximum"] == 150
    service_flags = {
        entry["flag"]: entry["value"]
        for entry in tools["nmap.service"].data["execution"]["allowed_args"]
    }
    assert service_flags["--top-ports"]["maximum"] == 1000


_REPO_ROOT = Path(__file__).resolve().parents[2]
_ADAPTER_LOCK = json.loads(
    (_REPO_ROOT / "tool-adapters" / "recon" / "images.lock.json").read_text()
)
ADAPTER_IMAGES = {
    tool_id: (
        f"{_ADAPTER_LOCK['images'][image_key]['repository']}"
        f"@{_ADAPTER_LOCK['images'][image_key]['digest']}"
    )
    for tool_id, image_key in _ADAPTER_LOCK["tools"].items()
}


def test_recon_adapter_sources_are_versioned_with_pinned_build_bases():
    repo_root = Path(__file__).resolve().parents[2]
    adapter_dir = repo_root / "tool-adapters" / "recon"
    tools = CatalogRegistry().load_tools()
    dockerfiles = {
        "dns.lookup": "Dockerfile.dns",
        "subdomain.discover": "Dockerfile.subdomains",
        "nmap": "Dockerfile.nmap",
        "nmap.service": "Dockerfile.nmap",
        "tls.inspect": "Dockerfile.tls",
        "httpx": "Dockerfile.httpx",
        "http.surface": "Dockerfile.http",
    }
    for tool_id, dockerfile in dockerfiles.items():
        execution = tools[tool_id].data["execution"]
        assert execution["container_image"] == ADAPTER_IMAGES[tool_id]
        text = (adapter_dir / dockerfile).read_text()
        from_lines = [line for line in text.splitlines() if line.startswith("FROM ")]
        assert len(from_lines) == 1
        assert re.fullmatch(r"FROM \S+@sha256:[0-9a-f]{64}", from_lines[0])
    for script in (
        "recon_common.py",
        "recon_dns.py",
        "recon_subdomains.py",
        "recon_tls.py",
        "recon_http.py",
    ):
        assert (adapter_dir / script).is_file()
    assert (adapter_dir / "wordlists" / "default.txt").is_file()
    build_script = (
        repo_root / "infrastructure" / "scripts" / "build-recon-tool-adapters.sh"
    ).read_text()
    assert "recon_adapter_images.py" in build_script
    assert " verify" in build_script
    assert " plan" in build_script
    lock = json.loads(
        (repo_root / "tool-adapters" / "recon" / "images.lock.json").read_text()
    )
    for tool_id, image_key in lock["tools"].items():
        execution = tools[tool_id].data["execution"]
        assert execution["container_image"] == ADAPTER_IMAGES[tool_id]
        assert execution["container_image"].startswith(
            f"ghcr.io/zeroq/metis/{image_key}@sha256:"
        )
        dockerfile = lock["images"][image_key]["dockerfile"]
        assert dockerfile in dockerfiles[tool_id] or dockerfile in dockerfiles.values()


def test_recon_adapter_scripts_run_against_local_fixture(tmp_path):
    adapter_dir = Path(__file__).resolve().parents[2] / "tool-adapters" / "recon"

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/":
                body = (
                    b"<html><head><title>Fixture Recon App</title>"
                    b'<meta name="generator" content="FixtureCMS">'
                    b'<script src="/static/app.js"></script>'
                    b'<script>fetch("/api/v1/items?limit=5")</script>'
                    b"</head><body>"
                    b'<a href="/search?q=fixture">Search</a>'
                    b'<a href="https://evil.example.net/out">External</a>'
                    b'<form method="post" action="/login">'
                    b'<input name="user" type="text" value="alice">'
                    b'<input name="password" type="password" value="hunter2">'
                    b"</form>"
                    b"fixture</body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Server", "FixtureServer")
                self.send_header("X-Powered-By", "FixtureStack")
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/robots.txt":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"User-agent: *\nDisallow:\n")
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format, *args):
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        completed = subprocess.run(
            [
                sys.executable,
                str(adapter_dir / "recon_http.py"),
                "--json",
                "--safe-paths",
                "--max-redirects",
                "1",
                "--rate-limit",
                "6000",
                "--timeout",
                "2",
                f"http://127.0.0.1:{port}/",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    finally:
        server.shutdown()
        server.server_close()
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert len(payload["results"]) == 1
    result = payload["results"][0]
    assert result["status_code"] == 200
    assert result["title"] == "Fixture Recon App"
    assert "FixtureServer" in result["headers"]["server"]
    assert "FixtureStack" in result["technologies"]
    assert "FixtureCMS" in result["technologies"]
    surface = result["surface"]
    assert "query_parameters" not in surface
    assert surface["forms"] == [
        {
            "method": "POST",
            "action": f"http://127.0.0.1:{port}/login",
            "inputs": [
                {"name": "user", "type": "text"},
                {"name": "password", "type": "password"},
            ],
        }
    ]
    assert f"http://127.0.0.1:{port}/search?q=fixture" in surface["links"]
    assert all("evil.example.net" not in link for link in surface["links"])
    assert surface["scripts"] == [f"http://127.0.0.1:{port}/static/app.js"]
    assert "/api/v1/items" in surface["js_routes"]
    assert "login_form" in surface["auth_hints"]
    assert "hunter2" not in json.dumps(result)
    assert "alice" not in json.dumps(result)
    assert [item["path"] for item in result["safe_paths"]] == ["/robots.txt"]
    assert result["safe_paths"][0]["status_code"] == 200

    dns = subprocess.run(
        [
            sys.executable,
            str(adapter_dir / "recon_dns.py"),
            "--json",
            "--record-types",
            "A",
            "--max-records",
            "2",
            "127.0.0.1",
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert dns.returncode == 0, dns.stderr
    dns_payload = json.loads(dns.stdout)
    assert dns_payload["records"][0]["name"] == "127.0.0.1"
    assert dns_payload["records"][0]["type"] == "A"
    assert dns_payload["records"][0]["value"] == "127.0.0.1"


# ---------------------------------------------------------------- parsers


def test_http_parser_normalizes_jsonl_tls_redirects_and_safe_paths():
    scope = _FakeScope({"inscope.example.local"})
    stdout = "\n".join(
        [
            json.dumps(
                {
                    "url": "https://inscope.example.local/",
                    "status_code": 200,
                    "title": "Fixture App",
                    "headers": {"Server": "nginx", "Content-Type": "text/html"},
                    "technologies": ["nginx", "react"],
                    "tls": {
                        "subject": "CN=inscope.example.local",
                        "issuer": "CN=Fixture CA",
                        "sans": ["inscope.example.local"],
                    },
                    "redirect_chain": [
                        "https://inscope.example.local/login",
                        "https://evil.example.net/steal",
                    ],
                    "safe_paths": [
                        {"path": "/robots.txt", "status_code": 200, "title": "robots"},
                        "https://evil.example.net/secret",
                    ],
                }
            ),
            "{not valid json",
            json.dumps({"url": "ftp://inscope.example.local/file"}),
        ]
    )
    result = normalize_tool_output(
        tool_id="httpx",
        stdout=stdout,
        truncated=True,
        targets=["https://inscope.example.local/"],
        invocation_id="inv-1",
        tool_version="1.4.0",
        catalog_commit_hash="a" * 40,
        scope_validator=scope,
    )
    assert result["parser_version"] == PARSER_VERSION
    assert result["parse_status"] == "partial"
    assert result["truncated"] is True
    assert result["invocation_id"] == "inv-1"
    records = result["records"]
    http = next(item for item in records if item["record_type"] == "http")
    assert http["status_code"] == 200
    assert http["title"] == "Fixture App"
    assert http["server"] == "nginx"
    assert http["technologies"] == ["nginx", "react"]
    assert http["tls"]["subject"] == "CN=inscope.example.local"
    assert http["redirect_chain"] == ["https://inscope.example.local/login"]
    paths = [item for item in records if item["record_type"] == "http_path"]
    assert [(item["path"], item["status_code"]) for item in paths] == [
        ("/robots.txt", 200)
    ]
    rejected_targets = {item["target"] for item in result["rejected"]}
    assert "https://evil.example.net/steal" in rejected_targets
    assert "https://evil.example.net/secret" in rejected_targets
    assert any("invalid JSON" in warning for warning in result["warnings"])
    assert any("truncated" in warning for warning in result["warnings"])


def test_http_parser_rejects_metadata_redirects_and_caps_redirect_hops():
    scope = _FakeScope({"*"})
    redirects = [f"https://inscope.example.local/hop-{index}" for index in range(7)]
    stdout = json.dumps(
        {
            "url": "http://inscope.example.local/",
            "status_code": 302,
            "redirect_chain": redirects,
            "safe_paths": [
                "http://169.254.169.254/latest/meta-data/",
                "http://[::1]:8080/",
                "/robots.txt",
            ],
        }
    )
    result = normalize_tool_output(
        tool_id="http.surface",
        stdout=stdout,
        targets=["http://inscope.example.local/"],
        scope_validator=scope,
    )
    http = next(item for item in result["records"] if item["record_type"] == "http")
    assert len(http["redirect_chain"]) == 5
    assert any("redirect chain truncated" in item for item in result["warnings"])
    rejected = {item["target"] for item in result["rejected"]}
    assert "http://169.254.169.254/latest/meta-data/" in rejected
    assert "http://[::1]:8080/" in rejected
    paths = [item for item in result["records"] if item["record_type"] == "http_path"]
    assert [item["path"] for item in paths] == ["/robots.txt"]


def test_nmap_parser_normalizes_xml_partial_xml_text_and_rejects_dtd():
    scope = _FakeScope({"inscope.example.local", "93.184.216.34"})
    xml = """<nmaprun>
      <host>
        <address addr="93.184.216.34" addrtype="ipv4"/>
        <hostnames><hostname name="inscope.example.local"/></hostnames>
        <ports>
          <port protocol="tcp" portid="443">
            <state state="open"/>
            <service name="https" product="nginx" version="1.25.3"/>
          </port>
          <port protocol="tcp" portid="22">
            <state state="closed"/><service name="ssh"/>
          </port>
        </ports>
      </host>
      <host>
        <address addr="198.51.100.7"/>
        <ports><port protocol="tcp" portid="80"><state state="open"/></port></ports>
      </host>
    </nmaprun>"""
    result = normalize_tool_output(
        tool_id="nmap",
        stdout=xml,
        targets=["inscope.example.local"],
        scope_validator=scope,
        tool_version="1.3.0",
        catalog_commit_hash="c" * 40,
        invocation_id="nmap-inv",
    )
    records = result["records"]
    assert len(records) == 1
    port = records[0]
    assert port["record_type"] == "port"
    assert port["host"] == "inscope.example.local"
    assert port["port"] == 443 and port["protocol"] == "tcp"
    assert port["service"]["name"] == "https"
    assert port["service"]["product"] == "nginx"
    assert port["service"]["version"] == "1.25.3"
    assert "Port 443/tcp open" in port["summary"]
    assert result["rejected"][0]["target"] == "198.51.100.7"
    assert result["parse_status"] == "partial"

    # DTD/entity declarations are rejected without evaluation, while the
    # benign DOCTYPE header emitted by real nmap XML is accepted.
    dtd = normalize_tool_output(
        tool_id="nmap",
        stdout='<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun/>',
        targets=["inscope.example.local"],
    )
    assert dtd["records"] == []
    assert dtd["parse_status"] == "error"
    assert any("DTD/entity" in item for item in dtd["warnings"])

    doctype = normalize_tool_output(
        tool_id="nmap",
        stdout=(
            '<?xml version="1.0"?>\n<!DOCTYPE nmaprun>\n'
            + xml
        ),
        targets=["inscope.example.local"],
        scope_validator=scope,
    )
    assert len(doctype["records"]) == 1
    assert doctype["records"][0]["port"] == 443

    # A truncated/partial XML stream recovers complete host elements.
    partial = normalize_tool_output(
        tool_id="nmap",
        stdout=(
            xml.split("</nmaprun>")[0]
            + '</nmaprun><nmaprun><host><address addr="93.184.216.34"/>'
        ),
        targets=["inscope.example.local"],
        scope_validator=scope,
        truncated=True,
    )
    assert len(partial["records"]) == 1
    assert any("recovered partial" in item for item in partial["warnings"])
    assert partial["parse_status"] == "partial"

    # Plain-text fallback is tolerated as untrusted text.
    text = normalize_tool_output(
        tool_id="nmap.service",
        stdout="inscope.example.local:8080/tcp open http-proxy\nmalformed line",
        targets=["inscope.example.local"],
        scope_validator=scope,
    )
    assert text["records"][0]["port"] == 8080
    assert text["records"][0]["service"]["name"] == "http-proxy"
    assert text["parse_status"] == "partial"


def test_dns_subdomain_and_tls_parsers_normalize_json_and_text_fallbacks():
    scope = _FakeScope({"inscope.example.local", "api.inscope.example.local"})
    dns_json = "\n".join(
        [
            json.dumps(
                {
                    "name": "inscope.example.local",
                    "type": "A",
                    "values": ["93.184.216.34"],
                }
            ),
            json.dumps({"name": "evil.example.net", "type": "A", "value": "203.0.113.9"}),
        ]
    )
    dns = normalize_tool_output(
        tool_id="dns.lookup",
        stdout=dns_json,
        targets=["inscope.example.local"],
        scope_validator=scope,
    )
    assert dns["records"][0]["record_type"] == "dns"
    assert dns["records"][0]["query_type"] == "A"
    assert dns["records"][0]["value"] == "93.184.216.34"
    assert dns["rejected"][0]["target"] == "evil.example.net"

    dns_text = normalize_tool_output(
        tool_id="dns.lookup",
        stdout="inscope.example.local. 300 IN A 93.184.216.34\n93.184.216.34\n",
        targets=["inscope.example.local"],
        scope_validator=scope,
    )
    assert [item["query_type"] for item in dns_text["records"]] == ["A", "A"]

    subs = normalize_tool_output(
        tool_id="subdomain.discover",
        stdout=json.dumps(
            {
                "subdomains": [
                    {"host": "api.inscope.example.local", "source": "approved-wordlist"},
                    {"host": "takeover.evil.example.net", "source": "approved-wordlist"},
                ]
            }
        ),
        targets=["inscope.example.local"],
        scope_validator=scope,
    )
    assert subs["records"][0]["host"] == "api.inscope.example.local"
    assert subs["records"][0]["source"] == "approved-wordlist"
    assert subs["rejected"][0]["target"] == "takeover.evil.example.net"

    tls = normalize_tool_output(
        tool_id="tls.inspect",
        stdout=json.dumps(
            {
                "host": "inscope.example.local",
                "port": 443,
                "protocol": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "certificate": {
                    "subject": "CN=inscope.example.local",
                    "issuer": "CN=Fixture CA",
                    "not_after": "2027-01-01T00:00:00Z",
                    "sans": ["inscope.example.local", "www.inscope.example.local"],
                },
            }
        ),
        targets=["inscope.example.local"],
        scope_validator=scope,
    )
    tls_record = tls["records"][0]
    assert tls_record["record_type"] == "tls"
    assert tls_record["certificate"]["subject"] == "CN=inscope.example.local"
    assert tls_record["certificate"]["sans"] == [
        "inscope.example.local",
        "www.inscope.example.local",
    ]
    assert tls_record["protocol"] == "TLSv1.3"

    tls_text = normalize_tool_output(
        tool_id="tls.inspect",
        stdout=(
            "subject=CN=inscope.example.local\n"
            "issuer=CN=Fixture CA\n"
            "Protocol: TLSv1.2\n"
            "Cipher: ECDHE-RSA-AES256-GCM-SHA384\n"
            "subject_alt_name=inscope.example.local, www.inscope.example.local\n"
        ),
        targets=["inscope.example.local"],
        scope_validator=scope,
    )
    assert tls_text["parse_status"] == "ok"
    text_tls = tls_text["records"][0]
    assert text_tls["protocol"] == "TLSv1.2"
    assert text_tls["cipher"] == "ECDHE-RSA-AES256-GCM-SHA384"
    assert text_tls["certificate"]["subject"] == "CN=inscope.example.local"
    assert text_tls["certificate"]["issuer"] == "CN=Fixture CA"


def test_parser_handles_errors_truncation_and_unsupported_tools():
    scope = _FakeScope({"inscope.example.local"})
    partial = normalize_tool_output(
        tool_id="httpx",
        stdout='{"url":"https://inscope.example.local/","status_code":500}\n{"broken"',
        stderr="warning: fixture failure\nAuthorization: Bearer secret-token",
        exit_code=2,
        targets=["https://inscope.example.local/"],
        scope_validator=scope,
    )
    assert partial["parse_status"] == "partial"
    assert partial["records"][0]["status_code"] == 500
    assert any("exited with code 2" in item for item in partial["warnings"])
    assert "secret-token" not in json.dumps(partial)

    empty = normalize_tool_output(tool_id="nmap", stdout="", targets=["inscope.example.local"])
    assert empty["parse_status"] == "empty"

    unsupported = normalize_tool_output(
        tool_id="unknown.tool", stdout="plain text", targets=["inscope.example.local"]
    )
    assert unsupported["parse_status"] == "unsupported"
    assert unsupported["parser_version"] == PARSER_VERSION


def test_mcp_fetch_normalizes_bounded_metadata_without_body_content():
    scope = _FakeScope({"inscope.example.local"})
    body_secret = "BODY-SECRET-TOKEN-" * 100
    result = normalize_tool_output(
        tool_id="mcp.fetch",
        stdout=(
            "Contents of https://inscope.example.local/login?next=/dashboard:\n"
            "# Sign in page\n\n"
            f"{body_secret}"
        ),
        targets=["https://inscope.example.local/"],
        invocation_id="inv-fetch-1",
        tool_version="1.2.0",
        catalog_commit_hash="f" * 40,
        scope_validator=scope,
    )
    assert result["parser_version"] == PARSER_VERSION
    assert result["result_schema"] == "mcp.fetch.result.v1"
    assert result["invocation_id"] == "inv-fetch-1"
    assert result["parse_status"] == "ok"
    from jsonschema import Draft202012Validator

    schema = json.loads(
        (
            Path(__file__).resolve().parents[2]
            / "schemas"
            / "mcp-fetch-normalized.schema.json"
        ).read_text()
    )
    Draft202012Validator(schema).validate(result)
    assert len(result["records"]) == 1
    record = result["records"][0]
    assert record["record_type"] == "http"
    assert record["url"] == "https://inscope.example.local/login?next=/dashboard"
    assert record["host"] == "inscope.example.local"
    assert record["path"] == "/login"
    assert record["method"] == "GET"
    assert record["title"] == "Sign in page"
    assert record["content_length"] > 0
    assert record["status_code"] is None
    assert body_secret not in json.dumps(result)

    raw_content = normalize_tool_output(
        tool_id="mcp.fetch",
        stdout=(
            "Content type application/json cannot be simplified to markdown, "
            "but here is the raw content:\n"
            "Contents of https://inscope.example.local/api/openapi.json:\n"
            '{"openapi":"3.1.0","secret":"do-not-retain"}'
        ),
        targets=["https://inscope.example.local/"],
        scope_validator=scope,
    )
    assert raw_content["parse_status"] == "ok"
    raw_record = raw_content["records"][0]
    assert raw_record["path"] == "/api/openapi.json"
    assert raw_record["content_type"] == "application/json"
    assert "do-not-retain" not in json.dumps(raw_content)


def test_mcp_fetch_rejects_malformed_truncated_and_out_of_scope_results():
    scope = _FakeScope({"inscope.example.local"})
    malformed = normalize_tool_output(
        tool_id="mcp.fetch",
        stdout="plain text without fetch header",
        targets=["https://inscope.example.local/"],
        scope_validator=scope,
    )
    assert malformed["parse_status"] == "error"
    assert malformed["records"] == []
    assert any("malformed" in item.lower() for item in malformed["warnings"])

    missing_newline = normalize_tool_output(
        tool_id="mcp.fetch",
        stdout="Contents of https://inscope.example.local/",
        targets=["https://inscope.example.local/"],
        scope_validator=scope,
    )
    assert missing_newline["parse_status"] == "error"
    assert missing_newline["records"] == []

    truncated_marker = normalize_tool_output(
        tool_id="mcp.fetch",
        stdout=(
            "Contents of https://inscope.example.local/long:\npartial content"
            "\n\n<error>Content truncated. Call the fetch tool with a start_index "
            "of 5000 to get more content.</error>"
        ),
        targets=["https://inscope.example.local/"],
        scope_validator=scope,
    )
    assert truncated_marker["parse_status"] == "error"
    assert truncated_marker["records"] == []
    assert "partial content" not in json.dumps(truncated_marker["records"])
    assert any("truncated" in item.lower() for item in truncated_marker["warnings"])

    truncated_output = normalize_tool_output(
        tool_id="mcp.fetch",
        stdout="Contents of https://inscope.example.local/long:\nsome content",
        truncated=True,
        targets=["https://inscope.example.local/"],
        scope_validator=scope,
    )
    assert truncated_output["parse_status"] == "error"
    assert truncated_output["records"] == []
    assert any("truncated" in item.lower() for item in truncated_output["warnings"])

    out_of_scope = normalize_tool_output(
        tool_id="mcp.fetch",
        stdout="Contents of https://evil.example.net/secret:\n# Secret",
        targets=["https://inscope.example.local/"],
        scope_validator=scope,
    )
    assert out_of_scope["parse_status"] == "error"
    assert out_of_scope["records"] == []
    assert out_of_scope["rejected"][0]["target"] == "https://evil.example.net/secret"
    assert "Secret" not in json.dumps(out_of_scope["rejected"])


# ------------------------------------------------------- executor policy/evidence


def _fake_recon_sandbox():
    return _RecordingSandbox(
        {
            "recon-dns": SandboxResult(
                0,
                json.dumps(
                    {
                        "name": "inscope.example.local",
                        "type": "A",
                        "value": "93.184.216.34",
                    }
                ).encode(),
                b"",
                False,
            ),
            "recon-subdomains": SandboxResult(
                0,
                b'{"host":"api.inscope.example.local","source":"approved"}\n',
                b"",
                False,
            ),
            "nmap": SandboxResult(
                0,
                b'<nmaprun><host><address addr="93.184.216.34"/>'
                b'<ports><port protocol="tcp" portid="443"><state state="open"/>'
                b'<service name="https" product="nginx"/></port></ports></host></nmaprun>',
                b"",
                False,
            ),
            "recon-tls": SandboxResult(
                0,
                json.dumps(
                    {
                        "host": "inscope.example.local",
                        "port": 443,
                        "certificate": {"subject": "CN=inscope.example.local"},
                    }
                ).encode(),
                b"",
                False,
            ),
            "httpx": SandboxResult(
                0,
                b'{"url":"https://inscope.example.local/","status_code":200,"title":"Fixture"}\n',
                b"",
                False,
            ),
            "recon-http": SandboxResult(
                0,
                b'{"url":"https://inscope.example.local/","status_code":200,"title":"Fixture"}\n',
                b"",
                False,
            ),
        }
    )


def test_real_recon_adapters_execute_in_docker_and_capture_provenance(
    people, tmp_path, settings
):
    settings.METIS_EVIDENCE_DIR = tmp_path / "evidence"
    engagement = _make_engagement(people, slug="recon-pack-adapters")
    catalog = CatalogRegistry()
    tools = catalog.load_tools()
    storage = LocalEvidenceStorage(tmp_path / "evidence")
    sandbox = _fake_recon_sandbox()
    executor = ToolExecutor(
        engagement,
        catalog=catalog,
        evidence_storage=storage,
    )
    executor.docker_sandbox = sandbox

    invocations = [
        (
            "dns.lookup",
            ToolInvocationRequest(
                tool_id="dns.lookup",
                targets=["inscope.example.local"],
                args=["--record-types", "A,TXT"],
            ),
        ),
        (
            "subdomain.discover",
            ToolInvocationRequest(
                tool_id="subdomain.discover",
                targets=["inscope.example.local"],
                args=["--wordlist", "small-approved", "--max-candidates", "25"],
                approved=True,
            ),
        ),
        (
            "nmap",
            ToolInvocationRequest(tool_id="nmap", targets=["inscope.example.local"]),
        ),
        (
            "nmap.service",
            ToolInvocationRequest(
                tool_id="nmap.service",
                targets=["inscope.example.local"],
                args=["--top-ports", "100"],
                approved=True,
            ),
        ),
        (
            "tls.inspect",
            ToolInvocationRequest(
                tool_id="tls.inspect",
                targets=["inscope.example.local"],
                args=["--port", "443"],
            ),
        ),
        (
            "httpx",
            ToolInvocationRequest(
                tool_id="httpx",
                targets=["https://inscope.example.local/"],
                args=["-rate-limit", "20"],
            ),
        ),
        (
            "http.surface",
            ToolInvocationRequest(
                tool_id="http.surface",
                targets=["https://inscope.example.local/"],
                args=["--max-redirects", "2", "--rate-limit", "25"],
            ),
        ),
    ]

    for tool_id, request in invocations:
        result = executor.execute(request)
        assert result.exit_code == 0
        invocation = ToolInvocation.objects.get(pk=result.invocation_id)
        assert invocation.status == ToolInvocation.Status.SUCCEEDED
        assert invocation.tool_id == tool_id
        assert invocation.tool_version == tools[tool_id].version
        assert invocation.catalog_commit_hash == tools[tool_id].git_commit_hash
        artifact = EvidenceArtifact.objects.get(
            tool_invocation=invocation, provenance__stream="stdout"
        )
        assert artifact.provenance["parser_version"] == PARSER_VERSION
        assert artifact.provenance["invocation_id"] == str(invocation.id)
        assert artifact.provenance["tool_id"] == tool_id
        assert artifact.provenance["tool_version"] == tools[tool_id].version
        assert artifact.provenance["catalog_commit_hash"] == tools[tool_id].git_commit_hash
        raw = storage.read_bytes(invocation.stdout_ref, expected_sha256=invocation.stdout_sha256)
        assert hashlib.sha256(raw).hexdigest() == invocation.stdout_sha256
        assert artifact.sha256 == invocation.stdout_sha256

    assert len(sandbox.specs) == 7
    for spec, (tool_id, _request) in zip(sandbox.specs, invocations, strict=True):
        execution = tools[tool_id].data["execution"]
        assert spec.container_image == execution["container_image"]
        assert spec.container_network == "bridge"
        assert spec.timeout_seconds <= execution["timeout_seconds"]
        assert spec.max_output_bytes <= execution["max_output_bytes"]


def test_recon_manifest_allowlists_scope_approval_and_egress_are_enforced(
    people, tmp_path, settings
):
    settings.METIS_EVIDENCE_DIR = tmp_path / "evidence"
    engagement = _make_engagement(
        people,
        slug="recon-pack-policy",
        cidr_rules=("0.0.0.0/0", "::/0"),
    )
    storage = LocalEvidenceStorage(tmp_path / "evidence")
    sandbox = _fake_recon_sandbox()
    executor = ToolExecutor(
        engagement,
        catalog=CatalogRegistry(),
        evidence_storage=storage,
    )
    executor.docker_sandbox = sandbox

    with pytest.raises(ToolPolicyViolation, match="Scope check failed"):
        executor.execute(
            ToolInvocationRequest(
                tool_id="nmap",
                targets=["https://evil.example.net"],
            )
        )
    assert sandbox.specs == []
    blocked = ToolInvocation.objects.latest("started_at")
    assert blocked.status == ToolInvocation.Status.BLOCKED

    # Always-dangerous literals are blocked even under an overly broad CIDR rule.
    for target in ("http://169.254.169.254/latest/meta-data/", "http://[::1]:8080/"):
        with pytest.raises(ToolPolicyViolation, match="Target address blocked"):
            executor.execute(
                ToolInvocationRequest(tool_id="httpx", targets=[target])
            )
    assert sandbox.specs == []

    for tool_id, args in (
        ("dns.lookup", ["--record-types", "EVIL"]),
        ("subdomain.discover", ["--max-candidates", "1000"]),
        ("tls.inspect", ["--port", "70000"]),
        ("http.surface", ["--max-redirects", "9"]),
        ("nmap", ["-oN", "/tmp/leak"]),
        ("nmap.service", ["--top-ports", "2000"]),
    ):
        with pytest.raises(ToolPolicyViolation):
            executor.execute(
                ToolInvocationRequest(
                    tool_id=tool_id,
                    targets=["inscope.example.local"],
                    args=args,
                    approved=True,
                )
            )
    assert sandbox.specs == []

    for gated in ("subdomain.discover", "nmap.service"):
        with pytest.raises(ToolPolicyViolation, match="requires explicit human approval"):
            executor.execute(
                ToolInvocationRequest(
                    tool_id=gated,
                    targets=["inscope.example.local"],
                )
            )
    assert sandbox.specs == []


def test_per_target_throttle_rejects_excess_calls_before_sandbox(
    people, tmp_path, settings
):
    settings.METIS_EVIDENCE_DIR = tmp_path / "evidence"
    engagement = _make_engagement(
        people,
        slug="recon-pack-throttle",
        policy={
            "max_requests_per_minute_per_target": 2,
            "min_target_interval_ms": 0,
        },
    )
    sandbox = _fake_recon_sandbox()
    executor = ToolExecutor(
        engagement,
        catalog=CatalogRegistry(),
        evidence_storage=LocalEvidenceStorage(tmp_path / "evidence"),
    )
    executor.docker_sandbox = sandbox
    request = ToolInvocationRequest(
        tool_id="httpx", targets=["https://inscope.example.local/"]
    )
    assert executor.execute(request).exit_code == 0
    assert executor.execute(request).exit_code == 0
    with pytest.raises(ToolPolicyViolation, match="Per-target rate limit exceeded"):
        executor.execute(request)
    assert len(sandbox.specs) == 2
    latest = ToolInvocation.objects.latest("started_at")
    assert latest.status == ToolInvocation.Status.BLOCKED
    assert "rate limit exceeded" in latest.error_message

    interval_engagement = _make_engagement(
        people,
        slug="recon-pack-interval",
        policy={"max_requests_per_minute_per_target": 0, "min_target_interval_ms": 60_000},
    )
    interval_executor = ToolExecutor(
        interval_engagement,
        catalog=CatalogRegistry(),
        evidence_storage=LocalEvidenceStorage(tmp_path / "evidence-interval"),
    )
    interval_executor.docker_sandbox = _fake_recon_sandbox()
    assert interval_executor.execute(request).exit_code == 0
    with pytest.raises(ToolPolicyViolation, match="minimum interval not met"):
        interval_executor.execute(request)


# --------------------------------------------------- local fake binary limits


class _FakeCatalog:
    def __init__(self, tool):
        self.tool = tool

    def load_tools(self):
        return {self.tool.artifact_id: self.tool}


def _local_tool(tool_id, command, *, max_output=1024, timeout=2):
    data = {
        "id": tool_id,
        "version": "1.0.0",
        "name": "Local fixture tool",
        "kind": "cli",
        "description": "Local fixture executable for timeout/output tests.",
        "requires_scope_check": True,
        "requires_approval": False,
        "execution": {
            "command": command,
            "allowed_args": [],
            "isolation": "local",
            "env_allowlist": [],
            "timeout_seconds": timeout,
            "max_output_bytes": max_output,
        },
    }
    return LoadedArtifact(
        artifact_id=tool_id,
        version="1.0.0",
        relative_path=f"tools/{tool_id}.yaml",
        git_commit_hash="b" * 40,
        data=data,
    )


def test_local_fake_binary_timeout_output_limit_and_partial_failure(
    people, tmp_path, settings
):
    settings.METIS_EVIDENCE_DIR = tmp_path / "evidence"
    timeout_engagement = _make_engagement(
        people,
        slug="recon-pack-local-timeout",
        allowed_tools=["fixture-timeout"],
    )
    noisy_engagement = _make_engagement(
        people,
        slug="recon-pack-local-noisy",
        allowed_tools=["httpx"],
    )
    storage = LocalEvidenceStorage(tmp_path / "evidence")

    sleeper = tmp_path / "sleep_fixture.py"
    sleeper.write_text("import time\ntime.sleep(5)\nprint('late')\n", encoding="utf-8")
    timeout_executor = ToolExecutor(
        timeout_engagement,
        catalog=_FakeCatalog(_local_tool("fixture-timeout", [sys.executable, str(sleeper)], timeout=1)),
        evidence_storage=storage,
    )
    with pytest.raises(ToolTimeoutError, match="timed out"):
        timeout_executor.execute(
            ToolInvocationRequest(tool_id="fixture-timeout", targets=["inscope.example.local"])
        )
    timed_out = ToolInvocation.objects.filter(engagement=timeout_engagement).latest("started_at")
    assert timed_out.status == ToolInvocation.Status.TIMED_OUT

    noisy = tmp_path / "noisy_fixture.py"
    noisy.write_text(
        "import sys\n"
        "print('{\"url\":\"https://inscope.example.local/\",\"status_code\":200}')\n"
        "print('{\"broken\"')\n"
        "sys.stdout.write('A' * 5000)\n"
        "sys.exit(2)\n",
        encoding="utf-8",
    )
    fixture_tool = _local_tool("httpx", [sys.executable, str(noisy)], max_output=1024)
    noisy_executor = ToolExecutor(
        noisy_engagement,
        catalog=_FakeCatalog(fixture_tool),
        evidence_storage=storage,
    )
    result = noisy_executor.execute(
        ToolInvocationRequest(tool_id="httpx", targets=["https://inscope.example.local/"])
    )
    assert result.exit_code == 2
    assert result.truncated is True
    assert len(result.stdout.encode("utf-8")) == 1024
    invocation = ToolInvocation.objects.get(pk=result.invocation_id)
    assert invocation.status == ToolInvocation.Status.FAILED
    assert invocation.output_truncated is True
    artifact = EvidenceArtifact.objects.get(
        tool_invocation=invocation, provenance__stream="stdout"
    )
    assert artifact.size_bytes == 1024
    assert artifact.provenance["parser_version"] == PARSER_VERSION

    normalized = normalize_tool_output(
        tool_id="httpx",
        stdout=result.stdout,
        stderr=result.stderr,
        exit_code=result.exit_code,
        truncated=result.truncated,
        targets=["https://inscope.example.local/"],
        invocation_id=str(invocation.id),
        tool_version=result.tool_version,
        catalog_commit_hash=result.catalog_commit_hash,
    )
    assert normalized["parse_status"] == "partial"
    assert normalized["records"][0]["status_code"] == 200
    assert normalized["truncated"] is True
    assert any("exited with code 2" in item for item in normalized["warnings"])


# ----------------------------------------------------------- runtime workflows


class _ScriptedProvider:
    def __init__(self, handler, *, model="fixture-recon-model"):
        self.handler = handler
        self.model = model
        self.requests = []
        self.calls = 0
        self.config = SimpleNamespace(
            provider_id=ProviderRole.OPENAI_COMPATIBLE,
            default_model=model,
            base_url="https://example.invalid/v1",
        )

    def discover(self):
        return ProviderInfo(
            provider_id=ProviderRole.OPENAI_COMPATIBLE,
            model=self.model,
            capabilities=ProviderCapabilities(
                streaming=False,
                tool_calling=True,
                structured_output=True,
            ),
            name="Fixture Provider",
        )

    def complete(self, request):
        self.calls += 1
        self.requests.append(request)
        return self.handler(request, self.calls)


def _worker(provider):
    return Worker(
        worker_id="recon-pack-worker",
        provider_factory=lambda: provider,
        poll_interval=0.01,
    )


def _fixture_sandbox_for_runner():
    outputs = {
        "recon-dns": SandboxResult(
            0,
            "\n".join(
                [
                    json.dumps(
                        {
                            "name": "inscope.example.local",
                            "type": "A",
                            "values": ["93.184.216.34"],
                        }
                    ),
                    json.dumps(
                        {
                            "name": "evil.example.net",
                            "type": "A",
                            "value": "203.0.113.99",
                        }
                    ),
                ]
            ).encode(),
            b"",
            False,
        ),
        "nmap": SandboxResult(
            0,
            b"""<nmaprun><host>
              <address addr="93.184.216.34" addrtype="ipv4"/>
              <hostnames><hostname name="inscope.example.local"/></hostnames>
              <ports>
                <port protocol="tcp" portid="80"><state state="open"/>
                  <service name="http" product="nginx" version="1.25"/></port>
                <port protocol="tcp" portid="443"><state state="open"/>
                  <service name="https" product="nginx" version="1.25"/></port>
              </ports>
            </host></nmaprun>""",
            b"",
            False,
        ),
        "recon-tls": SandboxResult(
            0,
            json.dumps(
                {
                    "host": "inscope.example.local",
                    "port": 443,
                    "protocol": "TLSv1.3",
                    "cipher": "TLS_AES_256_GCM_SHA384",
                    "certificate": {
                        "subject": "CN=inscope.example.local",
                        "issuer": "CN=Fixture CA",
                        "not_after": "2027-01-01T00:00:00Z",
                        "sans": ["inscope.example.local"],
                    },
                }
            ).encode(),
            b"",
            False,
        ),
        "recon-http": SandboxResult(
            0,
            json.dumps(
                {
                    "url": "https://inscope.example.local/",
                    "status_code": 200,
                    "title": "Fixture App",
                    "headers": {"server": "nginx", "content-type": "text/html"},
                    "technologies": ["nginx", "react"],
                    "tls": {"subject": "CN=inscope.example.local"},
                    "redirect_chain": [
                        "https://inscope.example.local/login",
                        "https://evil.example.net/out-of-scope",
                    ],
                    "safe_paths": [
                        {"path": "/robots.txt", "status_code": 200, "title": "robots"},
                        {"path": "/sitemap.xml", "status_code": 200, "title": "sitemap"},
                        "https://evil.example.net/secret",
                    ],
                }
            ).encode(),
            b"",
            False,
        ),
    }
    return _RecordingSandbox(outputs)


@pytest.mark.django_db(transaction=True)
def test_autonomous_recon_run_discovers_fixture_surface_with_evidence(
    people, settings, tmp_path, monkeypatch
):
    settings.METIS_EVIDENCE_DIR = tmp_path / "evidence"
    engagement = _make_engagement(people, slug="recon-pack-autonomous")
    Task.objects.create(
        engagement=engagement,
        title="Autonomous recon fixture",
        assigned_agent="recon-agent",
        timeout_seconds=30,
        max_retries=0,
    )
    sandbox = _fixture_sandbox_for_runner()
    monkeypatch.setattr(
        "runtime.tools.sandbox.DockerSandbox.run",
        lambda self, spec: sandbox.run(spec),
    )

    def handler(request, call_number):
        if call_number == 1:
            return CompletionResponse(
                content="",
                tool_calls=[
                    ToolCall(
                        id="dns-call",
                        name="dns__lookup",
                        arguments={
                            "targets": ["inscope.example.local"],
                            "args": ["--record-types", "A"],
                        },
                    ),
                    ToolCall(
                        id="nmap-call",
                        name="nmap",
                        arguments={"targets": ["inscope.example.local"]},
                    ),
                    ToolCall(
                        id="tls-call",
                        name="tls__inspect",
                        arguments={
                            "targets": ["inscope.example.local"],
                            "args": ["--port", "443"],
                        },
                    ),
                    ToolCall(
                        id="http-call",
                        name="http__surface",
                        arguments={
                            "targets": ["https://inscope.example.local/"],
                            "args": ["--max-redirects", "2", "--rate-limit", "20"],
                        },
                    ),
                ],
                usage=Usage(prompt_tokens=40, completion_tokens=20, total_tokens=60),
                model="fixture-recon-model",
                finish_reason="tool_calls",
            )
        return CompletionResponse(
            content='{"summary":"Fixture recon surface discovered.","limitations":["fixture only"]}',
            usage=Usage(prompt_tokens=50, completion_tokens=10, total_tokens=60),
            model="fixture-recon-model",
            finish_reason="stop",
        )

    provider = _ScriptedProvider(handler)
    worker = _worker(provider)
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)

    task = Task.objects.get(engagement=engagement, assigned_agent="recon-agent")
    run = AgentRun.objects.get(task=task)
    assert task.status == Task.Status.COMPLETED
    assert run.status == AgentRun.Status.COMPLETED
    assert provider.calls == 2
    assert len(sandbox.specs) == 4
    tool_results = run.output["tool_results"]
    assert len(tool_results) == 4
    assert {item["status"] for item in tool_results} == {"succeeded"}
    for item in tool_results:
        assert item["normalized"]["parser_version"] == PARSER_VERSION
        assert item["normalized"]["parse_status"] in ("ok", "partial")

    # In-scope discoveries are normalized; out-of-scope records are rejected.
    dns_result = next(item for item in tool_results if item["tool_id"] == "dns.lookup")
    assert [record["host"] for record in dns_result["normalized"]["records"]] == [
        "inscope.example.local"
    ]
    assert dns_result["normalized"]["rejected"][0]["target"] == "evil.example.net"

    nmap_result = next(item for item in tool_results if item["tool_id"] == "nmap")
    ports = {record["port"] for record in nmap_result["normalized"]["records"]}
    assert ports == {80, 443}
    assert all(record["record_type"] == "port" for record in nmap_result["normalized"]["records"])

    tls_result = next(item for item in tool_results if item["tool_id"] == "tls.inspect")
    assert tls_result["normalized"]["records"][0]["record_type"] == "tls"
    assert tls_result["normalized"]["records"][0]["certificate"]["issuer"] == "CN=Fixture CA"

    http_result = next(item for item in tool_results if item["tool_id"] == "http.surface")
    http_records = http_result["normalized"]["records"]
    assert any(record["record_type"] == "http" for record in http_records)
    assert {record["path"] for record in http_records if record["record_type"] == "http_path"} == {
        "/robots.txt",
        "/sitemap.xml",
    }
    rejected = {item["target"] for item in http_result["normalized"]["rejected"]}
    assert "https://evil.example.net/out-of-scope" in rejected
    assert "https://evil.example.net/secret" in rejected

    # Raw tool output evidence is immutable and linked with provenance.
    invocations = list(ToolInvocation.objects.filter(task_id=task.id))
    assert len(invocations) == 4
    storage = LocalEvidenceStorage(tmp_path / "evidence")
    for invocation in invocations:
        assert invocation.status == ToolInvocation.Status.SUCCEEDED
        artifact = EvidenceArtifact.objects.get(
            tool_invocation=invocation, provenance__stream="stdout"
        )
        assert artifact.provenance["parser_version"] == PARSER_VERSION
        assert artifact.provenance["invocation_id"] == str(invocation.id)
        assert artifact.provenance["catalog_commit_hash"] == invocation.catalog_commit_hash
        raw = storage.read_bytes(invocation.stdout_ref, expected_sha256=invocation.stdout_sha256)
        assert raw.decode("utf-8")

    # Normalized records become evidence-backed observations on the whiteboard.
    observations = list(
        AgentMessage.objects.filter(agent_run=run, message_type="OBSERVATION")
    )
    assert len(observations) == sum(
        len(item["normalized"]["observation_records"]) for item in tool_results
    )
    assert len(observations) >= 7
    for observation in observations:
        provenance = observation.payload["provenance"]
        assert provenance["parser_version"] == PARSER_VERSION
        assert provenance["tool_id"] in {
            "dns.lookup",
            "nmap",
            "tls.inspect",
            "http.surface",
        }
        assert provenance["invocation_id"]
        assert provenance["catalog_commit_hash"]
        assert observation.payload["evidence_refs"]
        assert observation.payload["summary"]
        invocation = ToolInvocation.objects.get(pk=provenance["invocation_id"])
        assert observation.payload["evidence_refs"] == [invocation.stdout_ref]

    # Materialized attack surface contains only in-scope fixture records.
    target = Target.objects.get(engagement=engagement, identifier="inscope.example.local")
    endpoint_urls = {endpoint.url for endpoint in Endpoint.objects.filter(engagement=engagement)}
    assert "https://inscope.example.local/" in endpoint_urls
    assert "https://inscope.example.local/robots.txt" in endpoint_urls
    assert "https://inscope.example.local/sitemap.xml" in endpoint_urls
    assert not Target.objects.filter(engagement=engagement, identifier="evil.example.net").exists()
    assert not Endpoint.objects.filter(engagement=engagement, host="evil.example.net").exists()
    assert Target.objects.filter(pk=target.pk).exists()
    assert Event.objects.filter(
        engagement=engagement, event_type="observation.created", agent_run_id=run.id
    ).count() == len(observations)


@pytest.mark.django_db(transaction=True)
def test_approval_controlled_recon_profile_pauses_and_resumes(
    people, settings, tmp_path, monkeypatch
):
    settings.METIS_EVIDENCE_DIR = tmp_path / "evidence"
    engagement = _make_engagement(people, slug="recon-pack-approval")
    Task.objects.create(
        engagement=engagement,
        title="Approval gated recon fixture",
        assigned_agent="recon-agent",
        timeout_seconds=30,
        max_retries=0,
    )
    sandbox = _fixture_sandbox_for_runner()
    monkeypatch.setattr(
        "runtime.tools.sandbox.DockerSandbox.run",
        lambda self, spec: sandbox.run(spec),
    )

    calls = {"count": 0}

    def handler(request, call_number):
        calls["count"] += 1
        if calls["count"] == 1:
            return CompletionResponse(
                content="",
                tool_calls=[
                    ToolCall(
                        id="service-call",
                        name="nmap__service",
                        arguments={
                            "targets": ["inscope.example.local"],
                            "args": ["--top-ports", "100"],
                        },
                    )
                ],
                model="fixture-recon-model",
                finish_reason="tool_calls",
            )
        return CompletionResponse(
            content='{"summary":"Approved service scan completed.","limitations":[]}',
            model="fixture-recon-model",
            finish_reason="stop",
        )

    provider = _ScriptedProvider(handler)
    worker = _worker(provider)
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)

    task = Task.objects.get(engagement=engagement, assigned_agent="recon-agent")
    run = AgentRun.objects.get(task=task)
    approval = ApprovalRequest.objects.get(task=task)
    assert task.status == Task.Status.WAITING_FOR_APPROVAL
    assert run.status == AgentRun.Status.WAITING_FOR_APPROVAL
    assert approval.status == ApprovalRequest.Status.PENDING
    assert approval.tool_id == "nmap.service"
    assert approval.targets == ["inscope.example.local"]
    assert approval.action["tool_id"] == "nmap.service"
    assert "100" in approval.action["args"]
    assert sandbox.specs == []
    assert provider.calls == 1

    approval_services.decide_approval_request(
        approval_request=approval,
        actor=people["lead"],
        decision="APPROVED",
        rationale="Authorized bounded service probe for this exact target.",
    )
    provider2 = _ScriptedProvider(handler)
    worker2 = _worker(provider2)
    assert worker2.run_once() == 1
    assert worker2.wait_for_idle(timeout=10)

    task.refresh_from_db()
    run.refresh_from_db()
    assert task.status == Task.Status.COMPLETED
    assert run.status == AgentRun.Status.COMPLETED
    assert len(sandbox.specs) == 1
    assert sandbox.specs[0].command[:2] == ["nmap", "-sT"]
    assert "--top-ports" in sandbox.specs[0].command
    assert "100" in sandbox.specs[0].command
    assert "inscope.example.local" in sandbox.specs[0].command
    invocation = ToolInvocation.objects.get(task_id=task.id)
    assert invocation.tool_id == "nmap.service"
    assert invocation.approved is True
    assert invocation.approval_request_id == approval.id
    assert invocation.status == ToolInvocation.Status.SUCCEEDED
    assert run.output["tool_results"][0]["status"] == "succeeded"
    assert ResponseHasObservation(run)
    assert "Pending approval" not in (run.error_message or "")


def ResponseHasObservation(run):
    return AgentMessage.objects.filter(
        agent_run=run,
        message_type="OBSERVATION",
        payload__provenance__tool_id="nmap.service",
    ).exists()


def test_http_parser_normalizes_list_shaped_headers_and_bounded_surface():
    scope = _FakeScope({"inscope.example.local"})
    stdout = json.dumps(
        {
            "url": "https://inscope.example.local/search?q=test",
            "status_code": 200,
            "title": "Search",
            "server": '["nginx/1.24.0 (Ubuntu)"]',
            "headers": {
                "Server": '["nginx/1.24.0 (Ubuntu)"]',
                "Connection": ["keep-alive"],
                "Content-Type": ["text/html; charset=utf-8"],
            },
            "technologies": '["React", "Next.js"]',
            "surface": {
                "query_parameters": ["q"],
                "forms": [
                    {
                        "method": "post",
                        "action": "/login",
                        "inputs": [
                            {"name": "username", "type": "text", "value": "secret-user"},
                            {"name": "password", "type": "password", "value": "secret-pass"},
                        ],
                    },
                    {
                        "method": "GET",
                        "action": "https://evil.example.net/stolen",
                    },
                ],
                "links": [
                    "/dashboard",
                    "https://evil.example.net/out",
                    "https://inscope.example.local/api/items",
                ],
                "scripts": ["/static/app.js"],
                "js_routes": ["/api/v1/users", "https://evil.example.net/route"],
                "auth_hints": ["login_form", "bad hint!"],
            },
        }
    )
    result = normalize_tool_output(
        tool_id="http.surface",
        stdout=stdout,
        targets=["https://inscope.example.local/search"],
        scope_validator=scope,
    )
    http = next(item for item in result["records"] if item["record_type"] == "http")
    assert http["server"] == "nginx/1.24.0 (Ubuntu)"
    assert http["headers"]["server"] == "nginx/1.24.0 (Ubuntu)"
    assert http["headers"]["connection"] == "keep-alive"
    assert http["headers"]["content-type"] == "text/html; charset=utf-8"
    surface = http["surface"]
    assert surface["query_parameters"] == ["q"]
    assert surface["forms"][0]["action"] == "https://inscope.example.local/login"
    assert surface["forms"][0]["inputs"] == [
        {"name": "username", "type": "text"},
        {"name": "password", "type": "password"},
    ]
    assert len(surface["forms"]) == 1
    assert surface["links"] == [
        "https://inscope.example.local/dashboard",
        "https://inscope.example.local/api/items",
    ]
    assert surface["scripts"] == ["https://inscope.example.local/static/app.js"]
    assert surface["js_routes"] == ["/api/v1/users"]
    assert surface["auth_hints"] == ["login_form"]
    assert "secret-user" not in json.dumps(result)
    assert "secret-pass" not in json.dumps(result)
    assert "evil.example.net" not in json.dumps(surface)
