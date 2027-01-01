"""Test helpers for evidence-backed recon observation fixtures (#58).

Production observations must reference captured tool output evidence and pass
deterministic re-verification. Tests that exercise materialization therefore
seed a real ``ToolInvocation``, immutable evidence artifact, and durable
``observation.created`` event instead of synthetic run-wide references.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import uuid
from xml.sax.saxutils import escape, quoteattr

from apps.events.models import Event
from apps.evidence.models import EvidenceArtifact
from apps.evidence.storage import LocalEvidenceStorage
from apps.executions.models import ToolInvocation
from django.utils import timezone
from runtime.tools.recon_normalize import PARSER_VERSION


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _infer_tool_id(observation: dict) -> str:
    record_type = str(observation.get("record_type") or "").lower()
    if record_type in ("port", "host_service"):
        return "nmap"
    if record_type in ("tls", "tls_certificate") or "certificate" in observation:
        return "tls.inspect"
    if record_type in ("dns", "dns_record") or "query_type" in observation:
        return "dns.lookup"
    if record_type == "subdomain" or "subdomain" in observation:
        return "subdomain.discover"
    return "httpx"


def _http_raw(observation: dict) -> dict:
    raw: dict = {}
    for key in (
        "url",
        "status_code",
        "title",
        "server",
        "technologies",
        "headers",
        "tls",
        "method",
        "redirect_chain",
        "content_type",
        "location",
        "surface",
    ):
        if key in observation and observation[key] is not None:
            raw[key] = copy.deepcopy(observation[key])
    if "technologies" not in raw and "technology_hints" in observation:
        raw["technologies"] = list(observation.get("technology_hints") or [])
    if not raw.get("url") and observation.get("host"):
        scheme = observation.get("scheme") or "http"
        url = f"{scheme}://{observation['host']}"
        if observation.get("port"):
            url += f":{observation['port']}"
        url += observation.get("path") or "/"
        raw["url"] = url
    return raw


def _port_raw(observation: dict) -> str:
    host = str(observation.get("host") or observation.get("target") or "")
    port = observation.get("port")
    protocol = observation.get("protocol") or "tcp"
    state = observation.get("state") or "open"
    service = observation.get("service") if isinstance(observation.get("service"), dict) else {}
    service_attrs = []
    for key in ("name", "product", "version", "extrainfo", "tunnel", "method"):
        value = service.get(key)
        if value:
            service_attrs.append(f"{key}={quoteattr(str(value))}")
    service_xml = ""
    if service_attrs or service.get("cpe"):
        service_xml = f"<service {' '.join(service_attrs)}>"
        for cpe in service.get("cpe") or []:
            service_xml += f"<cpe>{escape(str(cpe))}</cpe>"
        service_xml += "</service>"
    if host and _is_ip(host):
        host_xml = f'<address addr="{escape(host)}" addrtype="ipv4"/>'
    else:
        host_xml = (
            f'<address addr="{escape(host)}" addrtype="ipv4"/>'
            f'<hostnames><hostname name="{escape(host)}"/></hostnames>'
        )
    return (
        '<?xml version="1.0"?>'
        "<nmaprun>"
        "<host>"
        f"{host_xml}"
        f'<ports><port protocol="{escape(protocol)}" portid="{escape(str(port))}">'
        f'<state state="{escape(state)}"/>'
        f"{service_xml}"
        "</port></ports>"
        "</host>"
        "</nmaprun>"
    )


def _tls_raw(observation: dict) -> dict:
    raw = {
        key: copy.deepcopy(observation[key])
        for key in ("host", "port", "certificate", "tls_version", "cipher", "protocol")
        if key in observation and observation[key] is not None
    }
    return raw


def _dns_raw(observation: dict) -> dict:
    return {
        "records": [
            {
                "name": observation.get("host") or observation.get("name"),
                "type": observation.get("query_type") or "A",
                "value": observation.get("value"),
            }
        ]
    }


def _subdomain_raw(observation: dict) -> dict:
    return {
        "subdomains": [
            {
                "host": observation.get("host")
                or observation.get("subdomain")
                or observation.get("name"),
                "source": observation.get("source") or "wordlist",
            }
        ]
    }


def _build_raw_output(observation: dict, tool_id: str) -> bytes:
    if tool_id in ("nmap", "nmap.service"):
        text = _port_raw(observation)
    elif tool_id in ("http.surface", "httpx"):
        text = json.dumps(_http_raw(observation))
    elif tool_id == "tls.inspect":
        text = json.dumps(_tls_raw(observation))
    elif tool_id == "dns.lookup":
        text = json.dumps(_dns_raw(observation))
    elif tool_id == "subdomain.discover":
        text = json.dumps(_subdomain_raw(observation))
    elif tool_id == "mcp.fetch":
        url = observation.get("url") or ""
        title = observation.get("title") or ""
        body = f"# {title}\n\nfixture body" if title else "fixture body"
        text = f"Contents of {url}:\n{body}"
    else:
        text = json.dumps(_http_raw(observation))
    return text.encode("utf-8")


def _unique_ref(storage: LocalEvidenceStorage, preferred: str | None, slug: str) -> str:
    ref = preferred or f"{slug}/{uuid.uuid4().hex[:16]}.bin"
    if EvidenceArtifact.objects.filter(storage_ref=ref).exists():
        stem, dot, suffix = ref.rpartition(".")
        if dot:
            ref = f"{stem}-{uuid.uuid4().hex[:8]}.{suffix}"
        else:
            ref = f"{ref}-{uuid.uuid4().hex[:8]}"
    path = storage._resolve_ref(ref)
    if path.exists():
        stem, dot, suffix = ref.rpartition(".")
        ref = f"{stem}-{uuid.uuid4().hex[:8]}.{suffix}" if dot else f"{ref}-{uuid.uuid4().hex[:8]}"
    return ref


def create_tool_output(
    *,
    engagement,
    observation: dict,
    task=None,
    agent_run=None,
    evidence_refs: list[str] | None = None,
    raw_output: str | bytes | None = None,
    tool_id: str | None = None,
    tool_version: str = "1.0.0",
    catalog_commit_hash: str = "a" * 40,
    media_type: str = "application/json",
    exit_code: int = 0,
    artifact_tool_id: str | None = None,
):
    """Create an immutable captured tool-output fixture without an event.

    Returns ``(invocation, artifact, storage_ref, raw_bytes)``.
    """
    import hashlib

    clean_observation = copy.deepcopy(observation)
    resolved_tool_id = tool_id or _infer_tool_id(clean_observation)
    if raw_output is None:
        raw_bytes = _build_raw_output(clean_observation, resolved_tool_id)
    elif isinstance(raw_output, bytes):
        raw_bytes = raw_output
    elif isinstance(raw_output, str):
        raw_bytes = raw_output.encode("utf-8")
    else:
        raw_bytes = json.dumps(raw_output).encode("utf-8")

    storage = LocalEvidenceStorage()
    preferred = evidence_refs[0] if evidence_refs else None
    storage_ref = _unique_ref(storage, preferred, engagement.slug)
    target_path = storage._resolve_ref(storage_ref)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    with target_path.open("xb") as handle:
        handle.write(raw_bytes)

    digest = hashlib.sha256(raw_bytes).hexdigest()
    host = (
        clean_observation.get("host")
        or clean_observation.get("target")
        or clean_observation.get("url")
        or ""
    )
    invocation = ToolInvocation.objects.create(
        engagement=engagement,
        tool_id=resolved_tool_id,
        tool_version=tool_version,
        catalog_commit_hash=catalog_commit_hash,
        transport=ToolInvocation.Transport.CLI,
        targets=[str(host)][:1] if host else [],
        task_id=task.id if task is not None else None,
        agent_run_id=agent_run.id if agent_run is not None else None,
        status=ToolInvocation.Status.SUCCEEDED,
        exit_code=exit_code,
        stdout_ref=storage_ref,
        stdout_sha256=digest,
        stdout_size=len(raw_bytes),
        finished_at=timezone.now(),
    )
    artifact = EvidenceArtifact.objects.create(
        engagement=engagement,
        artifact_type=EvidenceArtifact.ArtifactType.TOOL_OUTPUT,
        media_type=media_type,
        storage_ref=storage_ref,
        sha256=digest,
        size_bytes=len(raw_bytes),
        provenance={
            "stream": "stdout",
            "parser_version": PARSER_VERSION,
            "invocation_id": str(invocation.id),
            "catalog_commit_hash": catalog_commit_hash,
        },
        capture_source=EvidenceArtifact.CaptureSource.TOOL,
        tool_invocation=invocation,
        tool_id=artifact_tool_id or resolved_tool_id,
        tool_version=tool_version,
        agent_run_id=agent_run.id if agent_run is not None else None,
        task_id=task.id if task is not None else None,
    )
    return invocation, artifact, storage_ref, raw_bytes


def create_observation_event(
    *,
    engagement,
    observation: dict,
    summary: str | None = None,
    task=None,
    agent_id: str = "recon-agent",
    agent_run=None,
    evidence_refs: list[str] | None = None,
    raw_output: str | bytes | None = None,
    tool_id: str | None = None,
    tool_version: str = "1.0.0",
    catalog_commit_hash: str = "a" * 40,
    media_type: str = "application/json",
    provenance: dict | None = None,
    artifact_tool_id: str | None = None,
):
    """Create an evidence-backed ``observation.created`` event and fixtures.

    Returns the durable Event with ``.evidence_ref``, ``.artifact``,
    ``.invocation``, and ``.raw_output`` attributes for test assertions.
    """
    clean_observation = copy.deepcopy(observation)
    resolved_tool_id = tool_id or _infer_tool_id(clean_observation)
    if raw_output is None:
        raw_bytes = _build_raw_output(clean_observation, resolved_tool_id)
    elif isinstance(raw_output, bytes):
        raw_bytes = raw_output
    elif isinstance(raw_output, str):
        raw_bytes = raw_output.encode("utf-8")
    else:
        raw_bytes = json.dumps(raw_output).encode("utf-8")

    storage = LocalEvidenceStorage()
    preferred = evidence_refs[0] if evidence_refs else None
    storage_ref = _unique_ref(storage, preferred, engagement.slug)
    target_path = storage._resolve_ref(storage_ref)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    with target_path.open("xb") as handle:
        handle.write(raw_bytes)

    import hashlib

    digest = hashlib.sha256(raw_bytes).hexdigest()
    host = (
        clean_observation.get("host")
        or clean_observation.get("target")
        or clean_observation.get("url")
        or ""
    )
    invocation = ToolInvocation.objects.create(
        engagement=engagement,
        tool_id=resolved_tool_id,
        tool_version=tool_version,
        catalog_commit_hash=catalog_commit_hash,
        transport=ToolInvocation.Transport.CLI,
        targets=[str(host)][:1] if host else [],
        task_id=task.id if task is not None else None,
        agent_run_id=agent_run.id if agent_run is not None else None,
        status=ToolInvocation.Status.SUCCEEDED,
        exit_code=0,
        stdout_ref=storage_ref,
        stdout_sha256=digest,
        stdout_size=len(raw_bytes),
        finished_at=timezone.now(),
    )
    artifact = EvidenceArtifact.objects.create(
        engagement=engagement,
        artifact_type=EvidenceArtifact.ArtifactType.TOOL_OUTPUT,
        media_type=media_type,
        storage_ref=storage_ref,
        sha256=digest,
        size_bytes=len(raw_bytes),
        provenance={
            "stream": "stdout",
            "parser_version": PARSER_VERSION,
            "invocation_id": str(invocation.id),
            "catalog_commit_hash": catalog_commit_hash,
        },
        capture_source=EvidenceArtifact.CaptureSource.TOOL,
        tool_invocation=invocation,
        tool_id=artifact_tool_id or resolved_tool_id,
        tool_version=tool_version,
        agent_run_id=agent_run.id if agent_run is not None else None,
        task_id=task.id if task is not None else None,
    )

    resolved_summary = summary or clean_observation.get("summary") or ""
    if not resolved_summary:
        resolved_summary = (
            clean_observation.get("url")
            or clean_observation.get("host")
            or f"Observed {resolved_tool_id} output"
        )
    clean_observation["summary"] = clean_observation.get("summary") or resolved_summary
    clean_observation["evidence_refs"] = [storage_ref]
    clean_observation["tool_invocation_ids"] = [str(invocation.id)]

    event_provenance = {
        **(clean_observation.get("provenance") or {}),
        **(provenance or {}),
        "tool_id": resolved_tool_id,
        "tool_version": tool_version,
        "catalog_commit_hash": catalog_commit_hash,
        "invocation_id": str(invocation.id),
        "parser_version": PARSER_VERSION,
        "evidence_sha256": digest,
        "evidence_refs": [storage_ref],
    }
    clean_observation["provenance"] = dict(event_provenance)

    event = Event.objects.create(
        engagement=engagement,
        event_type="observation.created",
        task_id=task.id if task is not None else None,
        agent_run_id=agent_run.id if agent_run is not None else None,
        payload={
            "kind": "observation",
            "summary": resolved_summary,
            "agent_id": agent_id,
            "task_id": str(task.id) if task is not None else None,
            "agent_run_id": str(agent_run.id) if agent_run is not None else None,
            "evidence_refs": [storage_ref],
            "tool_invocation_ids": [str(invocation.id)],
            "provenance": dict(event_provenance),
            "observation": clean_observation,
        },
    )
    event.evidence_ref = storage_ref
    event.artifact = artifact
    event.invocation = invocation
    event.raw_output = raw_bytes
    return event
