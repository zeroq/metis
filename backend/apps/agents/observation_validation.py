"""Schema validation and deterministic verification for recon observations (#58).

Model-supplied observations are untrusted claims. Every observed claim must
explicitly reference captured evidence/tool invocations from the same
engagement/run, and is verified against a deterministic re-parse of the
captured tool stdout before it can be published or materialized. Limitations
and model inferences are preserved as observations but are never materialized
into targets, endpoints, or follow-up work.
"""

from __future__ import annotations

import copy
import hashlib
import json
import uuid
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlparse

from apps.events.sanitize import sanitize_data, sanitize_text
from apps.evidence.models import EvidenceArtifact
from apps.evidence.storage import EvidenceStorageError, LocalEvidenceStorage
from apps.executions.models import ToolInvocation
from django.db import IntegrityError
from jsonschema import Draft202012Validator
from jsonschema import ValidationError as JsonSchemaValidationError

from .models import OrchestrationDecision

OBSERVATION_SCHEMA_PATH = (
    Path(__file__).resolve().parents[3] / "schemas" / "observation.schema.json"
)
OBSERVATION_SCHEMA_VERSION = 1

_KIND_BY_RECORD_TYPE = {
    "http": "http_endpoint",
    "http_endpoint": "http_endpoint",
    "http_path": "http_path",
    "port": "port_scan_finding",
    "port_scan_finding": "port_scan_finding",
    "host_service": "host_service",
    "tls": "tls_certificate",
    "tls_certificate": "tls_certificate",
    "dns": "dns_record",
    "dns_record": "dns_record",
    "subdomain": "subdomain",
    "limitation": "limitation_error",
    "error": "limitation_error",
    "limitation_error": "limitation_error",
}

_ENVELOPE_FIELDS = frozenset(
    {
        "schema_version",
        "observation_type",
        "claim_type",
        "record_type",
        "summary",
        "evidence_refs",
        "evidence_ref",
        "tool_invocation_ids",
        "tool_invocation_id",
        "invocation_id",
        "provenance",
        "extracted",
        "limitations",
        "limitation",
        "errors",
        "error",
        "confidence",
        "observed_at",
        "source",
        "message_id",
        "task_id",
        "agent_run_id",
        "agent_id",
        "agent_version",
        "observation_index",
    }
)

_HTTP_FIELDS = frozenset(
    {
        "url",
        "scheme",
        "host",
        "port",
        "path",
        "method",
        "status_code",
        "title",
        "server",
        "technologies",
        "technology_hints",
        "headers",
        "tls",
        "content_type",
        "content_length",
        "location",
        "redirect_chain",
        "parameters",
        "surface",
        "parent_url",
        "auth_context",
        "behavior",
        "request_ref",
        "response_ref",
        "target",
    }
)
_PORT_FIELDS = frozenset(
    {"host", "target", "port", "protocol", "state", "service", "addresses"}
)
_TLS_FIELDS = frozenset(
    {
        "host",
        "target",
        "port",
        "tls_version",
        "protocol",
        "cipher",
        "certificate",
    }
)
_DNS_FIELDS = frozenset({"host", "name", "target", "query_type", "value"})
_SUBDOMAIN_FIELDS = frozenset({"host", "name", "subdomain", "target", "source"})

_ALLOWED_CLAIM_FIELDS = {
    "http_endpoint": _HTTP_FIELDS,
    "http_path": _HTTP_FIELDS,
    "port_scan_finding": _PORT_FIELDS,
    "host_service": _PORT_FIELDS,
    "tls_certificate": _TLS_FIELDS,
    "dns_record": _DNS_FIELDS,
    "subdomain": _SUBDOMAIN_FIELDS,
}


@lru_cache(maxsize=1)
def _observation_validator() -> Draft202012Validator:
    schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def _text(value, limit: int = 500) -> str:
    if value is None or isinstance(value, (dict, list, tuple, set)):
        return ""
    return sanitize_text(str(value).strip(), max_length=limit)


def _clean_ref_list(value, *, limit: int = 20) -> list[str]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        return []
    refs: list[str] = []
    for item in value:
        ref = _text(item, 500)
        if ref and ref not in refs:
            refs.append(ref)
        if len(refs) >= limit:
            break
    return refs


def _clean_invocation_ids(payload: dict) -> list[str]:
    raw = payload.get("tool_invocation_ids")
    if isinstance(raw, str):
        raw = [raw]
    values = list(raw) if isinstance(raw, (list, tuple)) else []
    single = payload.get("tool_invocation_id")
    if single:
        values.append(single)
    provenance = payload.get("provenance")
    if isinstance(provenance, dict) and provenance.get("invocation_id"):
        values.append(provenance.get("invocation_id"))
    ids: list[str] = []
    for item in values:
        text = _text(item, 64)
        if text and text not in ids:
            ids.append(text)
        if len(ids) >= 10:
            break
    return ids


def _derive_summary(payload: dict) -> str:
    parts: list[str] = []
    for key in ("url", "host", "name", "target"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            parts.append(value.strip()[:300])
            break
    if payload.get("port") is not None:
        parts.append(f"port {payload.get('port')}")
    status = payload.get("status_code")
    if isinstance(status, (int, str)) and not isinstance(status, bool):
        parts.append(f"HTTP {status}")
    title = payload.get("title")
    if isinstance(title, str) and title.strip():
        parts.append(f"title={title.strip()[:120]}")
    return " - ".join(parts) if parts else ""


def infer_observation_type(payload: dict) -> str:
    raw_type = payload.get("observation_type") or payload.get("record_type")
    if isinstance(raw_type, str) and raw_type.strip():
        normalized = raw_type.strip().lower()
        if normalized in _KIND_BY_RECORD_TYPE:
            return _KIND_BY_RECORD_TYPE[normalized]
    if payload.get("limitation_error") or payload.get("limitation"):
        return "limitation_error"
    if payload.get("url") or payload.get("status_code") is not None:
        return "http_endpoint"
    if "certificate" in payload or "tls_version" in payload:
        return "tls_certificate"
    if "query_type" in payload:
        return "dns_record"
    if "subdomain" in payload:
        return "subdomain"
    if "port" in payload and ("service" in payload or "state" in payload):
        return "port_scan_finding"
    return "host_service"


def normalize_observation_fields(raw_payload: dict) -> dict:
    """Return a sanitized copy with schema envelope and derived HTTP/DNS fields."""
    clean = sanitize_data(copy.deepcopy(raw_payload))
    if not isinstance(clean, dict):
        return {}
    observation_type = infer_observation_type(clean)
    claim_type = clean.get("claim_type")
    if isinstance(claim_type, str):
        claim_type = claim_type.strip().lower()
        if claim_type == "inference":
            claim_type = "inferred"
    if claim_type not in ("observed", "inferred", "limitation"):
        claim_type = (
            "limitation" if observation_type == "limitation_error" else "observed"
        )
    if clean.get("inferred") is True:
        claim_type = "inferred"
    clean["schema_version"] = clean.get("schema_version") or OBSERVATION_SCHEMA_VERSION
    clean["observation_type"] = observation_type
    clean["claim_type"] = claim_type
    summary = clean.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        summary = _derive_summary(clean)
    if isinstance(summary, str) and summary.strip():
        clean["summary"] = _text(summary, 2000)
    if observation_type in ("http_endpoint", "http_path"):
        url = clean.get("url")
        if isinstance(url, str) and url.startswith(("http://", "https://")):
            parsed = urlparse(url)
            if parsed.hostname:
                clean.setdefault("scheme", parsed.scheme.lower())
                clean.setdefault("host", parsed.hostname.lower().rstrip("."))
                clean.setdefault("path", parsed.path or "/")
                if clean.get("port") is None and parsed.port is not None:
                    clean["port"] = parsed.port
    if observation_type == "dns_record":
        if not clean.get("host") and clean.get("name"):
            clean["host"] = _text(clean.get("name"), 255).lower().rstrip(".")
        if not clean.get("name") and clean.get("host"):
            clean["name"] = _text(clean.get("host"), 255).lower().rstrip(".")
    if observation_type == "tls_certificate" and clean.get("port") is None:
        clean["port"] = 443
    clean["evidence_refs"] = _clean_ref_list(
        clean.get("evidence_refs") or clean.get("evidence_ref")
    )
    invocation_ids = _clean_invocation_ids(clean)
    if invocation_ids:
        clean["tool_invocation_ids"] = invocation_ids
    else:
        clean.pop("tool_invocation_ids", None)
    clean.pop("tool_invocation_id", None)
    return clean


def validate_observation_schema(payload: dict) -> list[str]:
    errors: list[str] = []
    try:
        _observation_validator().validate(payload)
    except JsonSchemaValidationError as exc:
        path = ".".join(str(part) for part in exc.absolute_path) or "observation"
        errors.append(f"{path}: {exc.message}")
    observation_type = payload.get("observation_type")
    if observation_type in ("http_endpoint", "http_path"):
        url = payload.get("url")
        if isinstance(url, str):
            parsed = urlparse(url)
            host = _text(payload.get("host"), 255).lower().rstrip(".")
            if not parsed.hostname:
                errors.append("url: URL is missing a hostname.")
            elif host and (parsed.hostname.lower().rstrip(".") != host):
                errors.append("host: Host does not match the observation URL.")
            port = payload.get("port")
            if parsed.port is not None and port is not None:
                try:
                    if int(port) != int(parsed.port):
                        errors.append("port: Port does not match the observation URL.")
                except (TypeError, ValueError):
                    errors.append("port: Port must be an integer.")
    if observation_type in ("port_scan_finding", "host_service"):
        port = payload.get("port")
        if isinstance(port, bool):
            errors.append("port: Port must be an integer.")
    return errors


def _failure(reason_code: str, reason: str, **extra) -> dict:
    return {
        "ok": False,
        "materializable": False,
        "reason_code": reason_code,
        "reason": reason,
        **extra,
    }


def _artifact_for_ref(engagement, ref: str) -> EvidenceArtifact | None:
    return EvidenceArtifact.objects.filter(
        engagement=engagement, storage_ref=ref
    ).first()


def _parse_uuid(value: str):
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError, AttributeError):
        return None


def _read_verified_artifact(artifact: EvidenceArtifact, *, invocation=None) -> bytes:
    storage = LocalEvidenceStorage()
    if invocation is not None:
        expected = None
        if artifact.storage_ref == invocation.stdout_ref:
            expected = invocation.stdout_sha256 or artifact.sha256
        elif artifact.storage_ref == invocation.stderr_ref:
            expected = invocation.stderr_sha256 or artifact.sha256
        if expected and artifact.sha256 != expected:
            raise EvidenceStorageError("Evidence artifact digest does not match tool invocation.")
    content = storage.read_bytes(artifact.storage_ref, expected_sha256=artifact.sha256)
    if hashlib.sha256(content).hexdigest() != artifact.sha256:
        raise EvidenceStorageError("Evidence artifact SHA-256 integrity check failed.")
    return content


def _canonical_url(url: str) -> tuple:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port
    if (parsed.scheme.lower() == "http" and port == 80) or (
        parsed.scheme.lower() == "https" and port == 443
    ):
        port = None
    return (
        parsed.scheme.lower(),
        host,
        port,
        parsed.path or "/",
        parsed.query,
    )


def _norm_scalar(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return _text(value, 1000).casefold()


def _value_matches(claim_key: str, claimed, record_value) -> bool:
    if claimed is None or claimed == "" or claimed == [] or claimed == {}:
        return True
    if record_value is None:
        return False
    if claim_key == "url":
        if not isinstance(claimed, str) or not isinstance(record_value, str):
            return False
        return _canonical_url(claimed) == _canonical_url(record_value)
    if isinstance(claimed, bool) or isinstance(record_value, bool):
        return claimed == record_value
    if isinstance(claimed, int) and isinstance(record_value, int):
        return claimed == record_value
    if isinstance(claimed, str):
        if _norm_scalar(claimed) == _norm_scalar(record_value):
            return True
        try:
            return int(claimed) == int(record_value)
        except (TypeError, ValueError):
            return False
    if isinstance(claimed, (list, tuple)):
        if not isinstance(record_value, (list, tuple)):
            return False
        if any(isinstance(item, (dict, list, tuple)) for item in claimed) or any(
            isinstance(item, (dict, list, tuple)) for item in record_value
        ):
            return all(
                any(_value_matches(claim_key, item, candidate) for candidate in record_value)
                for item in claimed
            )
        record_norms = {_norm_scalar(item) for item in record_value}
        return all(_norm_scalar(item) in record_norms for item in claimed)
    if isinstance(claimed, dict):
        if not isinstance(record_value, dict):
            return False
        normalized_record = {
            str(key).lower(): item for key, item in record_value.items()
        }
        for key, value in claimed.items():
            lookup = str(key).lower()
            if lookup not in normalized_record:
                return False
            if not _value_matches(
                str(key), value, normalized_record[lookup]
            ):
                return False
        return True
    return _norm_scalar(claimed) == _norm_scalar(record_value)


def _record_identity(observation_type: str, record: dict) -> tuple | None:
    if observation_type in ("http_endpoint", "http_path"):
        url = record.get("url")
        if not url:
            return None
        return ("url", _canonical_url(url))
    if observation_type in ("port_scan_finding", "host_service"):
        host = _text(record.get("host") or record.get("target"), 255).lower().rstrip(".")
        port = record.get("port")
        protocol = _text(record.get("protocol") or "tcp", 16).lower()
        if not host or port is None:
            return None
        return ("port", host, int(port), protocol)
    if observation_type == "tls_certificate":
        host = _text(record.get("host") or record.get("target"), 255).lower().rstrip(".")
        if not host:
            return None
        return ("tls", host, int(record.get("port") or 443))
    if observation_type == "dns_record":
        host = _text(
            record.get("host") or record.get("name") or record.get("target"), 255
        ).lower().rstrip(".")
        query_type = _text(record.get("query_type"), 20).upper()
        value = _text(record.get("value"), 1000)
        if not host or not value:
            return None
        return ("dns", host, query_type, value.casefold())
    if observation_type == "subdomain":
        host = _text(
            record.get("host") or record.get("name") or record.get("subdomain"), 255
        ).lower().rstrip(".")
        return ("subdomain", host) if host else None
    return None


def _claim_matches_record(observation_type: str, claim: dict, record: dict) -> bool:
    identity = _record_identity(observation_type, claim)
    if identity is None or identity != _record_identity(observation_type, record):
        return False
    allowed = _ALLOWED_CLAIM_FIELDS.get(observation_type, frozenset())
    record_for_fields = dict(record)
    for key in list(claim.keys()):
        if key in _ENVELOPE_FIELDS:
            continue
        if key not in allowed:
            return False
        claimed = claim.get(key)
        if claimed is None or claimed == "" or claimed == [] or claimed == {}:
            continue
        record_key = key
        if key == "technology_hints":
            record_key = (
                "technologies"
                if record.get("technologies") is not None
                else "technology_hints"
            )
        elif key == "target":
            record_key = "target" if record.get("target") is not None else "host"
        elif key == "name":
            record_key = "name" if record.get("name") is not None else "host"
        elif key == "subdomain":
            record_key = "subdomain" if record.get("subdomain") is not None else "host"
        if record_key not in record_for_fields:
            return False
        if not _value_matches(key, claimed, record_for_fields.get(record_key)):
            return False
    return True


def _verify_against_invocation(
    *,
    engagement,
    observation: dict,
    invocation: ToolInvocation,
    evidence_refs: list[str],
    artifacts_by_ref: dict[str, EvidenceArtifact],
):
    from runtime.tools.recon_normalize import normalize_tool_output

    stdout_artifact = None
    if invocation.stdout_ref:
        stdout_artifact = artifacts_by_ref.get(invocation.stdout_ref)
        if stdout_artifact is None:
            stdout_artifact = EvidenceArtifact.objects.filter(
                engagement=engagement,
                storage_ref=invocation.stdout_ref,
                tool_invocation=invocation,
            ).first()
    if stdout_artifact is None:
        return _failure(
            "missing_captured_output",
            "Referenced tool invocation has no captured stdout evidence.",
            invocation_id=str(invocation.id),
        )
    try:
        stdout_bytes = _read_verified_artifact(stdout_artifact, invocation=invocation)
        stderr_text = ""
        if invocation.stderr_ref:
            stderr_artifact = artifacts_by_ref.get(invocation.stderr_ref) or (
                EvidenceArtifact.objects.filter(
                    engagement=engagement,
                    storage_ref=invocation.stderr_ref,
                    tool_invocation=invocation,
                ).first()
            )
            if stderr_artifact is not None:
                stderr_text = _read_verified_artifact(
                    stderr_artifact, invocation=invocation
                ).decode("utf-8", errors="replace")
    except (EvidenceStorageError, FileNotFoundError, OSError) as exc:
        return _failure(
            "evidence_integrity_failed",
            f"Captured tool evidence could not be verified: {exc}",
            invocation_id=str(invocation.id),
        )
    try:
        normalized = normalize_tool_output(
            tool_id=invocation.tool_id,
            stdout=stdout_bytes.decode("utf-8", errors="replace"),
            stderr=stderr_text,
            exit_code=invocation.exit_code if invocation.exit_code is not None else 0,
            truncated=bool(invocation.output_truncated),
            targets=list(invocation.targets or []),
            invocation_id=str(invocation.id),
            tool_version=invocation.tool_version or "",
            catalog_commit_hash=invocation.catalog_commit_hash or "",
            # Verification checks the claim against captured raw output; scope
            # enforcement happens deterministically before materialization or
            # tool execution and must not hide a captured fact that requires an
            # explicit scope-expansion gate.
            scope_validator=None,
        )
    except Exception as exc:  # noqa: BLE001 - parser failures reject the claim
        return _failure(
            "tool_result_unparseable",
            f"Referenced tool output could not be parsed deterministically: {exc}",
            invocation_id=str(invocation.id),
        )
    observation_type = observation.get("observation_type") or ""
    records = normalized.get("observation_records") or []
    matched = next(
        (
            record
            for record in records
            if isinstance(record, dict)
            and _claim_matches_record(observation_type, observation, record)
        ),
        None,
    )
    if matched is None:
        return _failure(
            "unsupported_observation",
            "Observation claim is not supported by the referenced captured tool result.",
            invocation_id=str(invocation.id),
            parser_version=normalized.get("parser_version"),
        )
    verified_refs = []
    verified_hashes: dict[str, str] = {}
    for ref in evidence_refs:
        artifact = artifacts_by_ref.get(ref) or _artifact_for_ref(engagement, ref)
        if artifact is not None and artifact.tool_invocation_id == invocation.id:
            verified_refs.append(ref)
            verified_hashes[ref] = artifact.sha256
    if stdout_artifact.storage_ref not in verified_refs:
        verified_refs.append(stdout_artifact.storage_ref)
        verified_hashes[stdout_artifact.storage_ref] = stdout_artifact.sha256
    return {
        "ok": True,
        "materializable": True,
        "payload": observation,
        "verification": {
            "tool_id": invocation.tool_id,
            "tool_version": invocation.tool_version or "",
            "catalog_commit_hash": invocation.catalog_commit_hash or "",
            "invocation_id": str(invocation.id),
            "parser_version": normalized.get("parser_version") or "",
            "parse_status": normalized.get("parse_status") or "",
            "evidence_sha256": stdout_artifact.sha256,
            "evidence_hashes": verified_hashes,
            "evidence_refs": verified_refs,
            "tool_invocation_ids": [str(invocation.id)],
        },
    }


def verify_observation_claim(
    *,
    engagement,
    observation: dict,
    run=None,
    expected_agent_run_id=None,
) -> dict:
    observation_type = observation.get("observation_type") or ""
    claim_type = observation.get("claim_type") or "observed"
    if observation_type == "limitation_error" or claim_type in (
        "limitation",
        "inferred",
    ):
        return {
            "ok": True,
            "materializable": False,
            "payload": observation,
            "verification": {},
        }
    if claim_type != "observed":
        return _failure(
            "invalid_claim_type",
            "Observation claim_type must be observed, inferred, or limitation.",
        )

    evidence_refs = list(observation.get("evidence_refs") or [])
    invocation_ids = list(observation.get("tool_invocation_ids") or [])
    if not evidence_refs and not invocation_ids:
        return _failure(
            "missing_evidence_reference",
            "Observation must explicitly reference captured evidence or tool invocation IDs.",
        )

    artifacts_by_ref: dict[str, EvidenceArtifact] = {}
    for ref in evidence_refs:
        artifact = _artifact_for_ref(engagement, ref)
        if artifact is None:
            return _failure(
                "unknown_evidence_reference",
                f"Referenced evidence was not found in this engagement: {ref}",
                evidence_ref=ref,
            )
        artifacts_by_ref[ref] = artifact

    invocations: list[ToolInvocation] = []
    for invocation_id in invocation_ids:
        invocation_uuid = _parse_uuid(invocation_id)
        invocation = (
            ToolInvocation.objects.filter(
                pk=invocation_uuid, engagement=engagement
            ).first()
            if invocation_uuid
            else None
        )
        if invocation is None:
            return _failure(
                "unknown_tool_invocation",
                f"Referenced tool invocation was not found in this engagement: {invocation_id}",
                invocation_id=invocation_id,
            )
        invocations.append(invocation)

    if not invocations and evidence_refs:
        derived_ids = []
        for artifact in artifacts_by_ref.values():
            if artifact.tool_invocation_id:
                derived_ids.append(str(artifact.tool_invocation_id))
            else:
                return _failure(
                    "missing_tool_invocation",
                    "Referenced evidence is not linked to a captured tool invocation.",
                    evidence_ref=artifact.storage_ref,
                )
        for invocation_id in dict.fromkeys(derived_ids):
            invocation = ToolInvocation.objects.filter(
                pk=invocation_id, engagement=engagement
            ).first()
            if invocation is None:
                return _failure(
                    "unknown_tool_invocation",
                    "Referenced evidence points to a missing tool invocation.",
                    invocation_id=invocation_id,
                )
            invocations.append(invocation)

    expected_run_id = run.id if run is not None else None
    if expected_run_id is None and expected_agent_run_id:
        parsed_run_id = _parse_uuid(expected_agent_run_id)
        if parsed_run_id is None:
            return _failure(
                "invalid_run_reference",
                "Observation references an invalid agent run ID.",
            )
        expected_run_id = parsed_run_id
    if expected_run_id is not None:
        for invocation in invocations:
            if invocation.agent_run_id != expected_run_id:
                return _failure(
                    "unrelated_tool_invocation",
                    "Observation may only reference tool invocations captured by this run.",
                    invocation_id=str(invocation.id),
                )

    if evidence_refs:
        linked_ids = {invocation.id for invocation in invocations}
        for ref, artifact in artifacts_by_ref.items():
            if artifact.tool_invocation_id not in linked_ids:
                return _failure(
                    "unrelated_evidence",
                    f"Evidence {ref} is not linked to the referenced tool invocation(s).",
                    evidence_ref=ref,
                )

    if not invocations:
        return _failure(
            "missing_tool_invocation",
            "Observation must reference a captured tool invocation.",
        )

    failures: list[dict] = []
    for invocation in invocations:
        # Any explicitly supplied evidence must verify for this invocation.
        for ref in evidence_refs:
            artifact = artifacts_by_ref[ref]
            if artifact.tool_invocation_id == invocation.id:
                try:
                    _read_verified_artifact(artifact, invocation=invocation)
                except (EvidenceStorageError, FileNotFoundError, OSError) as exc:
                    return _failure(
                        "evidence_integrity_failed",
                        f"Captured tool evidence could not be verified: {exc}",
                        invocation_id=str(invocation.id),
                        evidence_ref=ref,
                    )
        result = _verify_against_invocation(
            engagement=engagement,
            observation=observation,
            invocation=invocation,
            evidence_refs=evidence_refs,
            artifacts_by_ref=artifacts_by_ref,
        )
        if result.get("ok"):
            return result
        failures.append(result)

    return failures[0] if failures else _failure(
        "unsupported_observation",
        "Observation claim could not be verified against referenced tool output.",
    )


def validate_observation(
    *,
    engagement,
    raw_payload: dict,
    run=None,
    provenance_context: dict | None = None,
    expected_agent_run_id=None,
) -> dict:
    """Validate schema + deterministic support for one observation claim."""
    observation = normalize_observation_fields(raw_payload)
    if not observation:
        return _failure("invalid_observation", "Observation must be a JSON object.")
    schema_errors = validate_observation_schema(observation)
    if schema_errors:
        return _failure(
            "schema_invalid",
            "; ".join(schema_errors[:5]),
            schema_errors=schema_errors[:10],
            observation_type=observation.get("observation_type"),
        )
    result = verify_observation_claim(
        engagement=engagement,
        observation=observation,
        run=run,
        expected_agent_run_id=(
            expected_agent_run_id
            or (provenance_context or {}).get("agent_run_id")
        ),
    )
    if not result.get("ok"):
        result["observation_type"] = observation.get("observation_type")
        return result
    verification = result.get("verification") or {}
    context = dict(provenance_context or {})
    if run is not None:
        context.update(
            {
                "task_id": str(run.task_id) if run.task_id else None,
                "agent_run_id": str(run.id),
                "agent_id": run.agent_id,
                "agent_version": run.agent_version,
            }
        )
    context = sanitize_data({
        key: value for key, value in context.items() if value not in (None, "")
    })
    if verification:
        context.update(verification)
    payload = dict(observation)
    if verification:
        payload["evidence_refs"] = verification["evidence_refs"]
        payload["tool_invocation_ids"] = verification["tool_invocation_ids"]
    payload["provenance"] = context
    result["payload"] = payload
    return result


def record_observation_rejection(
    *,
    engagement,
    idempotency_key: str,
    reason: str,
    reason_code: str,
    details: dict | None = None,
    source_event_id=None,
    task=None,
    agent_run_id=None,
    event_type: str = "observation.rejected",
) -> bool:
    """Persist an explicit rejection/quarantine decision and durable event."""
    from apps.events.services import record_event

    clean_details = sanitize_data(
        {
            "reason_code": reason_code,
            "reason": sanitize_text(reason, max_length=1000),
            **(details or {}),
        }
    )
    try:
        _decision, created = OrchestrationDecision.objects.get_or_create(
            idempotency_key=idempotency_key[:200],
            defaults={
                "engagement": engagement,
                "action": OrchestrationDecision.Action.OBSERVATION_REJECTED,
                "rationale": sanitize_text(
                    f"Observation rejected ({reason_code}): {reason}", max_length=2000
                ),
                "details": clean_details,
                "source_event_id": source_event_id,
                "task": task,
            },
        )
    except IntegrityError:
        return False
    if not created:
        return False
    record_event(
        engagement=engagement,
        event_type=event_type,
        payload={
            **clean_details,
            "summary": sanitize_text(
                f"Rejected observation ({reason_code}).", max_length=300
            ),
        },
        task_id=task.id if task is not None else None,
        agent_run_id=agent_run_id,
    )
    return True
