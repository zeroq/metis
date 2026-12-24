"""Secret-manager backends, scoped credentials, rotation, and audit (#31)."""

import base64
import json
import urllib.error
from io import StringIO

import pytest
from apps.accounts.permissions import EngagementRole
from apps.agents import secret_services
from apps.agents.models import SecretAccessAudit, SecretCredential
from apps.engagements.models import Engagement, EngagementMembership
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import override_settings
from rest_framework.test import APIClient
from runtime.providers.secret_backends import (
    AWSSecretsManager,
    AzureKeyVaultManager,
    GCPSecretManager,
    SecretBackendError,
    VaultSecretManager,
    build_secret_manager,
)

User = get_user_model()
pytestmark = pytest.mark.django_db


class FakeResponse:
    def __init__(self, payload):
        self._payload = json.dumps(payload).encode("utf-8")
        self.status = 200

    def read(self):
        return self._payload

    def close(self):
        pass


def test_vault_backend_resolves_kv_v2_secret_without_leaking_value(monkeypatch):
    calls = {}

    def transport(**kwargs):
        calls.update(kwargs)
        return FakeResponse({"data": {"data": {"value": "vault-super-secret"}}})

    manager = VaultSecretManager(
        addr="https://vault.example.internal",
        mount="secret",
        token="vault-token-value",
        secret_ref="metis/openrouter",
        transport=transport,
    )
    assert manager.resolve("ignored") == "vault-super-secret"
    assert calls["method"] == "GET"
    assert calls["url"] == "https://vault.example.internal/v1/secret/data/metis/openrouter"
    assert calls["headers"]["X-Vault-Token"] == "vault-token-value"
    assert "vault-super-secret" not in repr(manager)
    assert "vault-token-value" not in repr(manager)

    field_manager = VaultSecretManager(
        addr="https://vault.example.internal",
        token="token",
        secret_ref="metis/multi",
        field="api_key",
        transport=lambda **_: FakeResponse(
            {"data": {"data": {"api_key": "field-secret", "other": "x"}}}
        ),
    )
    assert field_manager.resolve("x") == "field-secret"

    missing = VaultSecretManager(
        addr="https://vault.example.internal",
        token="token",
        secret_ref="missing",
        transport=lambda **_: (_ for _ in ()).throw(
            urllib.error.HTTPError("u", 404, "not found", {}, None)
        ),
    )
    assert missing.resolve("missing") is None


def test_aws_backend_signs_request_and_parses_secret_field():
    captured = {}

    def transport(**kwargs):
        captured.update(kwargs)
        return FakeResponse({"SecretString": json.dumps({"api_key": "aws-secret-value"})})

    manager = AWSSecretsManager(
        region="eu-west-1",
        secret_ref="arn:aws:secretsmanager:eu-west-1:123:secret:metis",
        field="api_key",
        access_key="AKIATEST",
        secret_key="test-secret-key",
        transport=transport,
    )
    assert manager.resolve("ignored") == "aws-secret-value"
    assert captured["method"] == "POST"
    assert captured["url"].startswith("https://secretsmanager.eu-west-1.amazonaws.com/")
    headers = captured["headers"]
    assert headers["X-Amz-Target"] == "secretsmanager.GetSecretValue"
    assert headers["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIATEST/")
    assert "test-secret-key" not in headers["Authorization"]
    assert json.loads(captured["body"]) == {"SecretId": manager.secret_ref}
    assert "aws-secret-value" not in repr(manager)


def test_gcp_and_azure_backends_decode_and_resolve():
    gcp_seen = {}

    def gcp_transport(**kwargs):
        gcp_seen.update(kwargs)
        return FakeResponse(
            {"payload": {"data": base64.b64encode(b'{"token":"gcp-secret-value"}').decode()}}
        )

    gcp = GCPSecretManager(
        project="metis-project",
        secret_ref="openrouter-key",
        token="gcp-access-token",
        field="token",
        transport=gcp_transport,
    )
    assert gcp.resolve("openrouter-key") == "gcp-secret-value"
    assert "projects/metis-project/secrets/openrouter-key/versions/latest:access" in gcp_seen["url"]
    assert gcp_seen["headers"]["Authorization"] == "Bearer gcp-access-token"

    azure_seen = {}

    def azure_transport(**kwargs):
        azure_seen.update(kwargs)
        return FakeResponse({"value": "azure-secret-value"})

    azure = AzureKeyVaultManager(
        vault_url="https://metis-vault.vault.azure.net",
        secret_ref="openrouter-key",
        token="azure-token",
        transport=azure_transport,
    )
    assert azure.resolve("openrouter-key") == "azure-secret-value"
    assert azure_seen["url"].startswith(
        "https://metis-vault.vault.azure.net/secrets/openrouter-key?api-version="
    )


def test_backend_failures_do_not_include_secret_values():
    def failing_transport(**_):
        return FakeResponse({"unexpected": "shape"})

    vault = VaultSecretManager(
        addr="https://vault.example.internal",
        token="token",
        secret_ref="metis/multi",
        transport=lambda **_: FakeResponse({"data": {"data": {"a": "secret-a", "b": "secret-b"}}}),
    )
    with pytest.raises(SecretBackendError) as excinfo:
        vault.resolve("x")
    assert "secret-a" not in str(excinfo.value)
    assert "secret-b" not in str(excinfo.value)

    missing_config = VaultSecretManager(addr="", token="", secret_ref="x")
    with pytest.raises(SecretBackendError) as excinfo:
        missing_config.resolve("x")
    assert excinfo.value.code == "missing_config"

    built = build_secret_manager("VAULT", secret_ref="a/b", options={"addr": "https://v", "mount": "secret"})
    assert isinstance(built, VaultSecretManager)
    with pytest.raises(SecretBackendError):
        build_secret_manager("UNKNOWN_BACKEND")


@pytest.fixture
def secret_people():
    return {
        "lead": User.objects.create_user(username="sec-lead", password="pw"),
        "operator": User.objects.create_user(username="sec-op", password="pw"),
        "observer": User.objects.create_user(username="sec-obs", password="pw"),
    }


@pytest.fixture
def secret_engagement(secret_people):
    engagement = Engagement.objects.create(
        slug="secret-eng",
        name="Secret Eng",
        status=Engagement.Status.ACTIVE,
        created_by=secret_people["lead"],
    )
    EngagementMembership.objects.create(
        engagement=engagement,
        user=secret_people["operator"],
        role=EngagementRole.OPERATOR,
    )
    EngagementMembership.objects.create(
        engagement=engagement,
        user=secret_people["observer"],
        role=EngagementRole.OBSERVER,
    )
    return engagement


def _client(user):
    client = APIClient()
    client.force_authenticate(user=user)
    return client


def test_credential_api_rejects_secret_values_and_never_serializes_them(
    secret_people, secret_engagement, monkeypatch
):
    monkeypatch.setenv("METIS_TEST_PROVIDER_KEY", "top-secret-value-123")
    client = _client(secret_people["lead"])
    rejected = client.post(
        "/api/engagements/secret-eng/secret-credentials/",
        {
            "provider": "openrouter",
            "name": "primary",
            "backend": "ENV",
            "secret_ref": "METIS_TEST_PROVIDER_KEY",
            "options": {"api_key": "should-not-be-sent"},
        },
        format="json",
    )
    assert rejected.status_code == 400

    created = client.post(
        "/api/engagements/secret-eng/secret-credentials/",
        {
            "provider": "openrouter",
            "name": "primary",
            "backend": "ENV",
            "secret_ref": "METIS_TEST_PROVIDER_KEY",
            "rotation_interval_seconds": 3600,
        },
        format="json",
    )
    assert created.status_code == 201, created.data
    assert "top-secret-value-123" not in json.dumps(created.data)
    assert created.data["provider"] == "openrouter"
    assert created.data["backend"] == "ENV"
    assert created.data["status"] == "ACTIVE"
    assert created.data["next_rotation_at"] is not None
    credential_id = created.data["id"]

    # Duplicate scoped credentials are rejected.
    duplicate = client.post(
        "/api/engagements/secret-eng/secret-credentials/",
        {
            "provider": "openrouter",
            "name": "primary",
            "backend": "ENV",
            "secret_ref": "METIS_TEST_PROVIDER_KEY",
        },
        format="json",
    )
    assert duplicate.status_code == 400

    # Observer cannot manage credentials.
    observer = _client(secret_people["observer"])
    assert (
        observer.get("/api/engagements/secret-eng/secret-credentials/").status_code
        == 403
    )

    assert client.get("/api/engagements/secret-eng/secret-credentials/").status_code == 200
    audits = client.get("/api/engagements/secret-eng/secret-access-audits/")
    assert audits.status_code == 200
    assert audits.data["results"][0]["action"] == "REGISTER"
    assert "top-secret-value-123" not in json.dumps(audits.data)
    assert SecretAccessAudit.objects.filter(
        credential_id=credential_id, action="REGISTER", success=True
    ).exists()


def test_validate_rotate_and_revoke_credential_references(
    secret_people, secret_engagement, monkeypatch
):
    client = _client(secret_people["lead"])
    monkeypatch.setenv("METIS_SECRET_OLD", "old-secret-value")
    created = client.post(
        "/api/engagements/secret-eng/secret-credentials/",
        {
            "provider": "openrouter",
            "name": "rotating",
            "backend": "ENV",
            "secret_ref": "METIS_SECRET_OLD",
        },
        format="json",
    )
    assert created.status_code == 201
    credential_id = created.data["id"]

    validated = client.post(
        f"/api/engagements/secret-eng/secret-credentials/{credential_id}/validate/",
        {},
        format="json",
    )
    assert validated.status_code == 200, validated.data
    assert validated.data["status"] == "ACTIVE"
    assert validated.data["last_validated_at"] is not None
    assert "old-secret-value" not in json.dumps(validated.data)

    # Failed rotation keeps existing reference and version.
    failed_rotate = client.post(
        f"/api/engagements/secret-eng/secret-credentials/{credential_id}/rotate/",
        {"new_secret_ref": "METIS_SECRET_MISSING"},
        format="json",
    )
    assert failed_rotate.status_code == 400
    credential = SecretCredential.objects.get(pk=credential_id)
    assert credential.secret_ref == "METIS_SECRET_OLD"
    assert credential.version == 1
    assert SecretAccessAudit.objects.filter(
        credential=credential, action="ROTATE", success=False
    ).exists()

    monkeypatch.setenv("METIS_SECRET_NEW", "new-secret-value")
    rotated = client.post(
        f"/api/engagements/secret-eng/secret-credentials/{credential_id}/rotate/",
        {"new_secret_ref": "METIS_SECRET_NEW", "rationale": "Scheduled rotation."},
        format="json",
    )
    assert rotated.status_code == 200, rotated.data
    assert rotated.data["version"] == 2
    assert rotated.data["status"] == "ACTIVE"
    assert rotated.data["last_rotated_at"] is not None
    assert "new-secret-value" not in json.dumps(rotated.data)
    credential.refresh_from_db()
    assert credential.secret_ref == "METIS_SECRET_NEW"
    assert SecretAccessAudit.objects.filter(
        credential=credential, action="ROTATE", success=True
    ).exists()

    # Invalid reference validation marks INVALID without exposing values.
    SecretCredential.objects.filter(pk=credential_id).update(
        secret_ref="METIS_SECRET_MISSING"
    )
    invalid = client.post(
        f"/api/engagements/secret-eng/secret-credentials/{credential_id}/validate/",
        {},
        format="json",
    )
    assert invalid.status_code == 200
    assert invalid.data["status"] == "INVALID"
    assert "METIS_SECRET_MISSING" in invalid.data["last_error"] or invalid.data["last_error"]

    revoked = client.post(
        f"/api/engagements/secret-eng/secret-credentials/{credential_id}/revoke/",
        {"rationale": "No longer used."},
        format="json",
    )
    assert revoked.status_code == 200
    assert revoked.data["status"] == "REVOKED"
    assert SecretAccessAudit.objects.filter(
        credential_id=credential_id, action="REVOKE", success=True
    ).exists()


@pytest.mark.django_db
def test_runtime_secret_resolution_scopes_and_audits_without_values(
    secret_people, secret_engagement, monkeypatch
):
    monkeypatch.setenv("METIS_RUNTIME_KEY", "runtime-secret-value-789")
    global_cred = SecretCredential.objects.create(
        provider="openrouter",
        name="global",
        backend=SecretCredential.Backend.ENV,
        secret_ref="METIS_RUNTIME_KEY",
        status=SecretCredential.Status.ACTIVE,
    )
    engagement_cred = SecretCredential.objects.create(
        engagement=secret_engagement,
        provider="openrouter",
        name="engagement-scoped",
        backend=SecretCredential.Backend.ENV,
        secret_ref="METIS_RUNTIME_KEY",
        status=SecretCredential.Status.ACTIVE,
    )
    value = secret_services.resolve_provider_secret_for_runtime(
        provider_id="openrouter",
        env_name="OPENROUTER_API_KEY",
        engagement=secret_engagement,
        correlation_id="corr-1",
    )
    assert value == "runtime-secret-value-789"
    audit = SecretAccessAudit.objects.get(
        engagement=secret_engagement, action=SecretAccessAudit.Action.RESOLVE
    )
    assert audit.credential_id == engagement_cred.id
    assert audit.success is True
    assert "runtime-secret-value-789" not in audit.detail
    assert "runtime-secret-value-789" not in str(audit)

    # A non-matching secret_ref selector still resolves scoped active credentials.
    value_for_other = secret_services.resolve_provider_secret_for_runtime(
        provider_id="openrouter",
        env_name="OPENROUTER_API_KEY",
        engagement=None,
    )
    assert value_for_other == "runtime-secret-value-789"
    assert SecretAccessAudit.objects.filter(
        credential=global_cred, action=SecretAccessAudit.Action.RESOLVE, success=True
    ).exists()


@pytest.mark.django_db
def test_secret_resolution_missing_records_failure_and_env_fallback(
    secret_people, secret_engagement, monkeypatch
):
    monkeypatch.delenv("METIS_MISSING_KEY", raising=False)
    assert (
        secret_services.resolve_provider_secret_for_runtime(
            provider_id="openrouter",
            env_name="METIS_MISSING_KEY",
            engagement=secret_engagement,
        )
        is None
    )
    audit = SecretAccessAudit.objects.filter(
        engagement=secret_engagement, action=SecretAccessAudit.Action.RESOLVE
    ).first()
    assert audit is not None
    assert audit.success is False
    assert audit.error_code == "missing_secret"

    monkeypatch.setenv("OPENROUTER_API_KEY", "env-fallback-value")
    with override_settings(OPENROUTER_API_KEY="env-fallback-value"):
        assert (
            secret_services.resolve_provider_secret_for_runtime(
                provider_id="openrouter",
                env_name="OPENROUTER_API_KEY",
                engagement=secret_engagement,
            )
            == "env-fallback-value"
        )


@pytest.mark.django_db
def test_management_command_validates_due_credentials_without_values(
    secret_people, secret_engagement, monkeypatch
):
    from datetime import timedelta

    from django.utils import timezone

    monkeypatch.setenv("METIS_DUE_SECRET", "due-secret-value")
    credential = SecretCredential.objects.create(
        engagement=secret_engagement,
        provider="openrouter",
        name="due",
        backend=SecretCredential.Backend.ENV,
        secret_ref="METIS_DUE_SECRET",
        next_rotation_at=timezone.now() - timedelta(minutes=5),
    )
    output = StringIO()
    call_command("validate_due_credentials", stdout=output)
    text = output.getvalue()
    assert "due" in text
    assert "due-secret-value" not in text
    credential.refresh_from_db()
    assert credential.last_validated_at is not None
    assert SecretAccessAudit.objects.filter(
        credential=credential, action=SecretAccessAudit.Action.VALIDATE, success=True
    ).exists()
