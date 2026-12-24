"""Secret-manager credential scoping, validation, rotation, and audit (#31).

Secret *values* only ever exist in local variables long enough to instantiate
a provider. They are never persisted, logged, returned by API serializers, or
written into audit details. Only non-secret references (path/ARN/name) and
metadata are stored in SQLite.
"""

from __future__ import annotations

import logging
from datetime import timedelta

from apps.engagements.audit import record_audit_event
from apps.engagements.models import EngagementAuditEvent
from apps.events.sanitize import sanitize_text
from apps.events.services import record_event
from django.db import transaction
from django.utils import timezone
from rest_framework.exceptions import ValidationError
from runtime.providers.base import resolve_secret
from runtime.providers.secret_backends import SecretBackendError, build_secret_manager

from .models import SecretAccessAudit, SecretCredential

logger = logging.getLogger("metis.agents.secrets")


def _actor_name(actor) -> str:
    if actor is None:
        return ""
    getter = getattr(actor, "get_username", None)
    return getter() if callable(getter) else str(actor)


def secret_audit(
    *,
    credential: SecretCredential | None,
    engagement=None,
    provider: str,
    secret_name: str,
    backend: str,
    action: str,
    success: bool,
    failure_reason: str = "",
    error_code: str = "",
    detail: str = "",
    actor=None,
    correlation_id: str = "",
) -> SecretAccessAudit:
    """Persist a secret access audit row without any secret value."""
    safe_detail = sanitize_text(
        " ".join(part for part in (detail, failure_reason) if part),
        max_length=500,
    )
    return SecretAccessAudit.objects.create(
        engagement=engagement or getattr(credential, "engagement", None),
        credential=credential,
        provider=provider[:80],
        secret_name=secret_name[:160],
        backend=backend[:32],
        action=action,
        success=success,
        error_code=(error_code or "")[:80],
        detail=safe_detail,
        actor=actor if getattr(actor, "is_authenticated", False) else None,
        actor_name=_actor_name(actor)[:160],
        correlation_id=(correlation_id or "")[:64],
    )


def _resolve_credential_value(credential: SecretCredential) -> str | None:
    if credential.backend == SecretCredential.Backend.ENV:
        name = (credential.secret_ref or credential.name or "").strip()
        if not name:
            return None
        return resolve_secret(name)
    manager = build_secret_manager(
        credential.backend,
        secret_ref=credential.secret_ref,
        options=credential.options or {},
    )
    return manager.resolve(credential.name)


def _safe_failure(exc: Exception) -> tuple[str, str]:
    if isinstance(exc, SecretBackendError):
        return exc.code, sanitize_text(str(exc), max_length=300)
    return type(exc).__name__.lower(), sanitize_text(
        f"Secret backend error: {type(exc).__name__}", max_length=300
    )


def _select_credentials(
    *,
    provider: str,
    engagement=None,
    secret_ref: str = "",
) -> list[SecretCredential]:
    """Return active credentials in scope, most specific first."""
    from django.db.models import Q

    queryset = SecretCredential.objects.filter(
        provider=provider, status=SecretCredential.Status.ACTIVE
    )
    if engagement is not None:
        queryset = queryset.filter(
            Q(engagement=engagement) | Q(engagement__isnull=True)
        )
    else:
        queryset = queryset.filter(engagement__isnull=True)
    if secret_ref:
        specific = list(
            queryset.filter(
                Q(name=secret_ref) | Q(secret_ref=secret_ref)
            ).order_by("-created_at")
        )
        if specific:
            return specific
    return list(queryset.order_by("-created_at"))


def resolve_provider_secret_for_runtime(
    *,
    provider_id: str,
    env_name: str,
    engagement=None,
    secret_ref: str = "",
    actor=None,
    correlation_id: str = "",
) -> str | None:
    """Resolve a provider credential for runtime use with audit records.

    Managed credentials scoped to the engagement (or global) are tried first,
    then the environment variable fallback. Failures are audited without
    values and never raised as raw provider errors containing secrets.
    """
    credentials = _select_credentials(
        provider=provider_id, engagement=engagement, secret_ref=secret_ref
    )
    for credential in credentials:
        try:
            value = _resolve_credential_value(credential)
        except Exception as exc:  # noqa: BLE001 - audited safe failure
            code, detail = _safe_failure(exc)
            secret_audit(
                credential=credential,
                engagement=engagement,
                provider=provider_id,
                secret_name=credential.name,
                backend=credential.backend,
                action=SecretAccessAudit.Action.RESOLVE,
                success=False,
                error_code=code,
                detail=detail,
                actor=actor,
                correlation_id=correlation_id,
            )
            continue
        if value:
            secret_audit(
                credential=credential,
                engagement=engagement,
                provider=provider_id,
                secret_name=credential.name,
                backend=credential.backend,
                action=SecretAccessAudit.Action.RESOLVE,
                success=True,
                detail="Resolved credential for runtime provider call.",
                actor=actor,
                correlation_id=correlation_id,
            )
            return value
        secret_audit(
            credential=credential,
            engagement=engagement,
            provider=provider_id,
            secret_name=credential.name,
            backend=credential.backend,
            action=SecretAccessAudit.Action.RESOLVE,
            success=False,
            error_code="not_found",
            detail="Secret reference did not resolve to a value.",
            actor=actor,
            correlation_id=correlation_id,
        )

    fallback = resolve_secret(env_name)
    if fallback:
        return fallback
    if not credentials:
        secret_audit(
            credential=None,
            engagement=engagement,
            provider=provider_id,
            secret_name=env_name,
            backend=SecretCredential.Backend.ENV,
            action=SecretAccessAudit.Action.RESOLVE,
            success=False,
            error_code="missing_secret",
            detail="No managed credential configured and environment variable is unset.",
            actor=actor,
            correlation_id=correlation_id,
        )
    return None


def validate_credential(
    *,
    credential: SecretCredential,
    actor=None,
    correlation_id: str = "",
) -> SecretCredential:
    """Resolve and validate a credential; persist status without values."""
    now = timezone.now()
    success = False
    error_code = ""
    error_detail = ""
    try:
        value = _resolve_credential_value(credential)
    except Exception as exc:  # noqa: BLE001
        error_code, error_detail = _safe_failure(exc)
    else:
        success = bool(value)
        if not success:
            error_code = "not_found"
            error_detail = "Secret reference did not resolve to a value."

    with transaction.atomic():
        if success:
            credential.status = SecretCredential.Status.ACTIVE
            credential.last_validated_at = now
            credential.last_error = ""
            update_fields = [
                "status",
                "last_validated_at",
                "last_error",
                "updated_at",
            ]
        else:
            credential.status = SecretCredential.Status.INVALID
            credential.last_error = sanitize_text(error_detail, max_length=500)
            update_fields = ["status", "last_error", "updated_at"]
        credential.save(update_fields=update_fields)
        secret_audit(
            credential=credential,
            engagement=credential.engagement,
            provider=credential.provider,
            secret_name=credential.name,
            backend=credential.backend,
            action=SecretAccessAudit.Action.VALIDATE,
            success=success,
            error_code=error_code,
            detail=error_detail if not success else "Credential validation succeeded.",
            actor=actor,
            correlation_id=correlation_id,
        )
        if credential.engagement_id:
            record_audit_event(
                engagement=credential.engagement,
                actor=actor,
                action=EngagementAuditEvent.Action.SECRET_CREDENTIAL_VALIDATED,
                target_type="secret_credential",
                target_id=str(credential.id),
                summary=(
                    f"Validated secret credential '{credential.name}' for "
                    f"{credential.provider}: {'ok' if success else 'failed'}."
                ),
                details={
                    "provider": credential.provider,
                    "backend": credential.backend,
                    "name": credential.name,
                    "success": success,
                    "error_code": error_code,
                },
                correlation_id=correlation_id or None,
            )
    return credential


def register_credential(
    *,
    engagement=None,
    actor,
    provider: str,
    name: str,
    backend: str,
    secret_ref: str = "",
    options: dict | None = None,
    rotation_interval_seconds: int = 0,
    correlation_id: str = "",
) -> SecretCredential:
    """Register a non-secret credential reference and audit it."""
    now = timezone.now()
    with transaction.atomic():
        credential = SecretCredential.objects.create(
            engagement=engagement,
            provider=provider,
            name=name,
            backend=backend,
            secret_ref=secret_ref or name,
            options=dict(options or {}),
            status=SecretCredential.Status.ACTIVE,
            rotation_interval_seconds=max(0, int(rotation_interval_seconds or 0)),
            next_rotation_at=(
                now + timedelta(seconds=int(rotation_interval_seconds))
                if rotation_interval_seconds
                else None
            ),
            created_by=actor if getattr(actor, "is_authenticated", False) else None,
        )
        secret_audit(
            credential=credential,
            engagement=engagement,
            provider=provider,
            secret_name=name,
            backend=backend,
            action=SecretAccessAudit.Action.REGISTER,
            success=True,
            detail="Registered secret credential reference.",
            actor=actor,
            correlation_id=correlation_id,
        )
        if engagement is not None:
            record_audit_event(
                engagement=engagement,
                actor=actor,
                action=EngagementAuditEvent.Action.SECRET_CREDENTIAL_REGISTERED,
                target_type="secret_credential",
                target_id=str(credential.id),
                summary=(
                    f"Registered secret credential '{name}' for provider '{provider}'."
                ),
                details={
                    "provider": provider,
                    "backend": backend,
                    "name": name,
                    "rotation_interval_seconds": credential.rotation_interval_seconds,
                },
                correlation_id=correlation_id or None,
            )
    return credential


def update_credential(
    *,
    credential: SecretCredential,
    actor,
    updates: dict,
    rationale: str = "",
    correlation_id: str = "",
) -> SecretCredential:
    allowed = {"secret_ref", "options", "rotation_interval_seconds"}
    changed = {}
    with transaction.atomic():
        for key, value in updates.items():
            if key not in allowed:
                continue
            if key == "options" and not isinstance(value, dict):
                raise ValidationError({"options": "options must be an object."})
            if key == "rotation_interval_seconds":
                value = max(0, int(value))
            if getattr(credential, key) != value:
                changed[key] = value
                setattr(credential, key, value)
        if "rotation_interval_seconds" in changed:
            credential.next_rotation_at = (
                timezone.now()
                + timedelta(seconds=credential.rotation_interval_seconds)
                if credential.rotation_interval_seconds
                else None
            )
            changed["next_rotation_at"] = credential.next_rotation_at
        if changed:
            update_fields = [*changed.keys(), "updated_at"]
            credential.save(update_fields=update_fields)
            secret_audit(
                credential=credential,
                engagement=credential.engagement,
                provider=credential.provider,
                secret_name=credential.name,
                backend=credential.backend,
                action=SecretAccessAudit.Action.UPDATE,
                success=True,
                detail="Updated credential reference metadata.",
                actor=actor,
                correlation_id=correlation_id,
            )
            if credential.engagement_id:
                record_audit_event(
                    engagement=credential.engagement,
                    actor=actor,
                    action=EngagementAuditEvent.Action.SECRET_CREDENTIAL_UPDATED,
                    target_type="secret_credential",
                    target_id=str(credential.id),
                    summary=(
                        f"Updated secret credential '{credential.name}' for "
                        f"provider '{credential.provider}'."
                    ),
                    details={
                        "provider": credential.provider,
                        "backend": credential.backend,
                        "changed_fields": sorted(changed.keys()),
                    },
                    rationale=rationale,
                    correlation_id=correlation_id or None,
                )
    return credential


def rotate_credential(
    *,
    credential: SecretCredential,
    actor,
    new_secret_ref: str = "",
    options: dict | None = None,
    rationale: str = "",
    correlation_id: str = "",
) -> SecretCredential:
    """Rotate a credential reference after validating the candidate.

    Rotation updates the reference/options (the operator updates the actual
    secret in the external manager) and validates it before incrementing the
    version. Secret values are never accepted or stored here.
    """
    now = timezone.now()
    old_secret_ref = credential.secret_ref
    old_options = dict(credential.options or {})
    if new_secret_ref:
        credential.secret_ref = new_secret_ref.strip()
    if options is not None:
        credential.options = dict(options)
    try:
        value = _resolve_credential_value(credential)
    except Exception as exc:  # noqa: BLE001
        error_code, detail = _safe_failure(exc)
        value = None
        validation_error = detail
        validation_code = error_code
    else:
        validation_error = "" if value else "Secret reference did not resolve to a value."
        validation_code = "" if value else "not_found"
    if not value:
        credential.secret_ref = old_secret_ref
        credential.options = old_options
        # Record the failed rotation attempt and raise without mutating state.
        secret_audit(
            credential=credential,
            engagement=credential.engagement,
            provider=credential.provider,
            secret_name=credential.name,
            backend=credential.backend,
            action=SecretAccessAudit.Action.ROTATE,
            success=False,
            error_code=validation_code,
            detail=validation_error,
            actor=actor,
            correlation_id=correlation_id,
        )
        raise ValidationError(
            {"rotation": "New credential reference failed validation; existing reference retained."}
        )

    with transaction.atomic():
        credential.version = int(credential.version or 0) + 1
        credential.status = SecretCredential.Status.ACTIVE
        credential.last_validated_at = now
        credential.last_rotated_at = now
        credential.last_error = ""
        credential.next_rotation_at = (
            now + timedelta(seconds=credential.rotation_interval_seconds)
            if credential.rotation_interval_seconds
            else None
        )
        credential.save()
        secret_audit(
            credential=credential,
            engagement=credential.engagement,
            provider=credential.provider,
            secret_name=credential.name,
            backend=credential.backend,
            action=SecretAccessAudit.Action.ROTATE,
            success=True,
            detail=f"Rotated credential reference to version {credential.version}.",
            actor=actor,
            correlation_id=correlation_id,
        )
        if credential.engagement_id:
            record_audit_event(
                engagement=credential.engagement,
                actor=actor,
                action=EngagementAuditEvent.Action.SECRET_CREDENTIAL_ROTATED,
                target_type="secret_credential",
                target_id=str(credential.id),
                summary=(
                    f"Rotated secret credential '{credential.name}' for "
                    f"provider '{credential.provider}' to version {credential.version}."
                ),
                details={
                    "provider": credential.provider,
                    "backend": credential.backend,
                    "version": credential.version,
                },
                rationale=rationale,
                correlation_id=correlation_id or None,
            )
            record_event(
                engagement=credential.engagement,
                event_type="secret.credential.rotated",
                actor=actor,
                payload={
                    "secret_credential_id": str(credential.id),
                    "provider": credential.provider,
                    "name": credential.name,
                    "version": credential.version,
                },
                correlation_id=correlation_id or None,
            )
    return credential


def revoke_credential(
    *,
    credential: SecretCredential,
    actor,
    rationale: str = "",
    correlation_id: str = "",
) -> SecretCredential:
    with transaction.atomic():
        credential.status = SecretCredential.Status.REVOKED
        credential.save(update_fields=["status", "updated_at"])
        secret_audit(
            credential=credential,
            engagement=credential.engagement,
            provider=credential.provider,
            secret_name=credential.name,
            backend=credential.backend,
            action=SecretAccessAudit.Action.REVOKE,
            success=True,
            detail="Revoked secret credential reference.",
            actor=actor,
            correlation_id=correlation_id,
        )
        if credential.engagement_id:
            record_audit_event(
                engagement=credential.engagement,
                actor=actor,
                action=EngagementAuditEvent.Action.SECRET_CREDENTIAL_REVOKED,
                target_type="secret_credential",
                target_id=str(credential.id),
                summary=(
                    f"Revoked secret credential '{credential.name}' for "
                    f"provider '{credential.provider}'."
                ),
                details={
                    "provider": credential.provider,
                    "backend": credential.backend,
                },
                rationale=rationale,
                correlation_id=correlation_id or None,
            )
    return credential


def due_rotation_credentials(*, now=None):
    now = now or timezone.now()
    return SecretCredential.objects.filter(
        status=SecretCredential.Status.ACTIVE,
        next_rotation_at__isnull=False,
        next_rotation_at__lte=now,
    ).order_by("next_rotation_at", "id")


def validate_due_credentials(*, actor=None) -> list[SecretCredential]:
    results = []
    for credential in due_rotation_credentials():
        results.append(validate_credential(credential=credential, actor=actor))
    return results
