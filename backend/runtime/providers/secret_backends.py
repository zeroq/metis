"""Concrete secret-manager backends (#31).

Supports HashiCorp Vault (KV v2), AWS Secrets Manager, GCP Secret Manager,
and Azure Key Vault using stdlib HTTP/SigV4 so deployments do not need large
vendor SDKs. Every backend accepts an injectable ``transport`` for tests.

Secret values are returned only to the calling resolver and are never logged,
included in exceptions, ``repr``, or persisted.
"""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import hmac
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any


class SecretBackendError(Exception):
    """Safe backend error that never contains secret values."""

    def __init__(self, message: str, *, code: str = "backend_error") -> None:
        super().__init__(message)
        self.code = code


def _default_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None = None,
    timeout: float | None = 15.0,
) -> Any:
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    return urllib.request.urlopen(request, timeout=timeout)


def _response_status(resp: Any) -> int:
    return int(getattr(resp, "status", getattr(resp, "code", 200)) or 200)


def _read_json(resp: Any, *, backend: str) -> dict:
    try:
        raw = resp.read()
    finally:
        close = getattr(resp, "close", None)
        if callable(close):
            close()
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    try:
        data = json.loads(raw or "{}")
    except (TypeError, ValueError) as exc:
        raise SecretBackendError(
            f"{backend} returned a non-JSON response.", code="invalid_response"
        ) from exc
    if not isinstance(data, dict):
        raise SecretBackendError(
            f"{backend} returned an unexpected response shape.",
            code="invalid_response",
        )
    return data


def _optional_json_field(value: str, field: str) -> str:
    if not field:
        return value
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return value
    if isinstance(parsed, dict) and field in parsed:
        item = parsed[field]
        return item if isinstance(item, str) else json.dumps(item, sort_keys=True)
    return value


class VaultSecretManager:
    """HashiCorp Vault KV v2 reader using the HTTP API."""

    def __init__(
        self,
        *,
        addr: str = "",
        mount: str = "secret",
        token: str | None = None,
        token_env: str = "VAULT_TOKEN",
        secret_ref: str = "",
        field: str = "",
        transport: Callable[..., Any] | None = None,
        timeout: float = 15.0,
    ) -> None:
        self.addr = (addr or os.environ.get("VAULT_ADDR", "")).rstrip("/")
        self.mount = mount or "secret"
        self._token = token if token is not None else os.environ.get(token_env, "")
        self.secret_ref = secret_ref
        self.field = field
        self._transport = transport or _default_transport
        self.timeout = timeout

    def __repr__(self) -> str:
        return f"VaultSecretManager(addr={self.addr!r}, mount={self.mount!r})"

    def _path(self, name: str) -> str:
        ref = (self.secret_ref or name or "").strip().strip("/")
        if not ref:
            raise SecretBackendError("A Vault secret path is required.", code="missing_reference")
        if ref.startswith(f"{self.mount}/"):
            return ref
        if "/data/" in ref:
            return ref
        return f"{self.mount}/data/{ref}"

    def resolve(self, name: str) -> str | None:
        if not self.addr:
            raise SecretBackendError("VAULT_ADDR is not configured.", code="missing_config")
        if not self._token:
            raise SecretBackendError("Vault token is not configured.", code="missing_credentials")
        path = self._path(name)
        url = f"{self.addr}/v1/{urllib.parse.quote(path, safe='/')}"
        try:
            resp = self._transport(
                method="GET",
                url=url,
                headers={"X-Vault-Token": self._token, "Accept": "application/json"},
                body=None,
                timeout=self.timeout,
            )
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise SecretBackendError(
                f"Vault request failed with HTTP {exc.code}.", code="http_error"
            ) from None
        except Exception as exc:  # noqa: BLE001 - never expose request details
            raise SecretBackendError(
                f"Vault request failed: {type(exc).__name__}.", code="transport_error"
            ) from None
        data = _read_json(resp, backend="Vault")
        body = data.get("data")
        if isinstance(body, dict) and isinstance(body.get("data"), dict):
            body = body["data"]
        if not isinstance(body, dict):
            return None
        if self.field:
            value = body.get(self.field)
        elif "value" in body:
            value = body.get("value")
        elif len(body) == 1:
            value = next(iter(body.values()))
        else:
            raise SecretBackendError(
                "Vault secret has multiple fields; configure a field option.",
                code="ambiguous_secret",
            )
        return value if isinstance(value, str) else (str(value) if value is not None else None)


class AWSSecretsManager:
    """AWS Secrets Manager GetSecretValue client with pure-Python SigV4."""

    def __init__(
        self,
        *,
        region: str = "",
        secret_ref: str = "",
        field: str = "",
        access_key: str | None = None,
        secret_key: str | None = None,
        session_token: str | None = None,
        transport: Callable[..., Any] | None = None,
        timeout: float = 15.0,
        endpoint_url: str = "",
    ) -> None:
        self.region = region or os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION", "")
        self.secret_ref = secret_ref
        self.field = field
        self._access_key = access_key if access_key is not None else os.environ.get("AWS_ACCESS_KEY_ID", "")
        self._secret_key = secret_key if secret_key is not None else os.environ.get("AWS_SECRET_ACCESS_KEY", "")
        self._session_token = (
            session_token
            if session_token is not None
            else os.environ.get("AWS_SESSION_TOKEN", "")
        )
        self._transport = transport or _default_transport
        self.timeout = timeout
        self.endpoint_url = (endpoint_url or os.environ.get("AWS_SECRETS_MANAGER_ENDPOINT_URL", "")).rstrip("/")

    def __repr__(self) -> str:
        return f"AWSSecretsManager(region={self.region!r})"

    def _endpoint(self) -> tuple[str, str, str]:
        if not self.region:
            raise SecretBackendError("AWS region is not configured.", code="missing_config")
        if self.endpoint_url:
            parsed = urllib.parse.urlparse(self.endpoint_url)
            host = parsed.netloc
            return self.endpoint_url.rstrip("/") + "/", host, parsed.path.rstrip("/") + "/"
        return (
            f"https://secretsmanager.{self.region}.amazonaws.com/",
            f"secretsmanager.{self.region}.amazonaws.com",
            "/",
        )

    def _signed_headers(self, url: str, host: str, canonical_uri: str, body: bytes) -> dict[str, str]:
        if not self._access_key or not self._secret_key:
            raise SecretBackendError(
                "AWS credentials are not configured.", code="missing_credentials"
            )
        now = _dt.datetime.now(_dt.UTC)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        service = "secretsmanager"
        target = "secretsmanager.GetSecretValue"
        content_type = "application/x-amz-json-1.1"
        payload_hash = hashlib.sha256(body).hexdigest()
        canonical_headers = (
            f"content-type:{content_type}\n"
            f"host:{host}\n"
            f"x-amz-date:{amz_date}\n"
            f"x-amz-target:{target}\n"
        )
        signed_headers = "content-type;host;x-amz-date;x-amz-target"
        if self._session_token:
            canonical_headers += f"x-amz-security-token:{self._session_token}\n"
            signed_headers += ";x-amz-security-token"
        canonical_request = "\n".join(
            [
                "POST",
                canonical_uri or "/",
                "",
                canonical_headers,
                signed_headers,
                payload_hash,
            ]
        )
        scope = f"{date_stamp}/{self.region}/{service}/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            ]
        )
        def sign(key: bytes, msg: str) -> bytes:
            return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

        k_date = sign(("AWS4" + self._secret_key).encode("utf-8"), date_stamp)
        k_region = sign(k_date, self.region)
        k_service = sign(k_region, service)
        k_signing = sign(k_service, "aws4_request")
        signature = hmac.new(
            k_signing, string_to_sign.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        headers = {
            "Content-Type": content_type,
            "Host": host,
            "X-Amz-Date": amz_date,
            "X-Amz-Target": target,
            "Authorization": (
                f"AWS4-HMAC-SHA256 Credential={self._access_key}/{scope}, "
                f"SignedHeaders={signed_headers}, Signature={signature}"
            ),
        }
        if self._session_token:
            headers["X-Amz-Security-Token"] = self._session_token
        return headers

    def resolve(self, name: str) -> str | None:
        secret_id = (self.secret_ref or name or "").strip()
        if not secret_id:
            raise SecretBackendError(
                "An AWS secret ID is required.", code="missing_reference"
            )
        base_url, host, canonical_uri = self._endpoint()
        url = base_url + "?"
        # SigV4 signs the canonical query (empty); the actual URL needs no query.
        url = base_url
        body = json.dumps({"SecretId": secret_id}).encode("utf-8")
        headers = self._signed_headers(url, host, canonical_uri, body)
        try:
            resp = self._transport(
                method="POST",
                url=url,
                headers=headers,
                body=body,
                timeout=self.timeout,
            )
        except urllib.error.HTTPError as exc:
            if exc.code in (400, 404) and "ResourceNotFoundException" in (
                str(getattr(exc, "read", lambda: b"")() or "")
            ):
                return None
            raise SecretBackendError(
                f"AWS Secrets Manager request failed with HTTP {exc.code}.",
                code="http_error",
            ) from None
        except Exception as exc:  # noqa: BLE001
            raise SecretBackendError(
                f"AWS Secrets Manager request failed: {type(exc).__name__}.",
                code="transport_error",
            ) from None
        data = _read_json(resp, backend="AWS Secrets Manager")
        value = data.get("SecretString")
        if value is None and data.get("SecretBinary"):
            try:
                value = base64.b64decode(data["SecretBinary"]).decode("utf-8")
            except Exception:  # noqa: BLE001
                raise SecretBackendError(
                    "AWS secret binary payload could not be decoded as text.",
                    code="invalid_response",
                ) from None
        if not isinstance(value, str):
            return None
        return _optional_json_field(value, self.field)


class GCPSecretManager:
    """GCP Secret Manager REST access client."""

    def __init__(
        self,
        *,
        project: str = "",
        secret_ref: str = "",
        version: str = "latest",
        field: str = "",
        token: str | None = None,
        token_env: str = "GCP_ACCESS_TOKEN",
        transport: Callable[..., Any] | None = None,
        timeout: float = 15.0,
    ) -> None:
        self.project = project or os.environ.get("GCP_PROJECT_ID") or os.environ.get(
            "GOOGLE_CLOUD_PROJECT", ""
        )
        self.secret_ref = secret_ref
        self.version = version or "latest"
        self.field = field
        self._token = (
            token
            if token is not None
            else (
                os.environ.get(token_env, "")
                or os.environ.get("GOOGLE_OAUTH_ACCESS_TOKEN", "")
            )
        )
        self._transport = transport or _default_transport
        self.timeout = timeout

    def __repr__(self) -> str:
        return f"GCPSecretManager(project={self.project!r})"

    def resolve(self, name: str) -> str | None:
        if not self._token:
            raise SecretBackendError(
                "GCP access token is not configured.", code="missing_credentials"
            )
        ref = (self.secret_ref or name or "").strip().strip("/")
        if not ref:
            raise SecretBackendError(
                "A GCP secret name is required.", code="missing_reference"
            )
        if ref.startswith("projects/"):
            resource = ref
        else:
            if not self.project:
                raise SecretBackendError(
                    "GCP project is not configured.", code="missing_config"
                )
            resource = f"projects/{self.project}/secrets/{ref}"
        url = (
            f"https://secretmanager.googleapis.com/v1/{resource}/versions/"
            f"{urllib.parse.quote(self.version, safe='')}:access"
        )
        try:
            resp = self._transport(
                method="GET",
                url=url,
                headers={
                    "Authorization": f"Bearer {self._token}",
                    "Accept": "application/json",
                },
                body=None,
                timeout=self.timeout,
            )
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise SecretBackendError(
                f"GCP Secret Manager request failed with HTTP {exc.code}.",
                code="http_error",
            ) from None
        except Exception as exc:  # noqa: BLE001
            raise SecretBackendError(
                f"GCP Secret Manager request failed: {type(exc).__name__}.",
                code="transport_error",
            ) from None
        data = _read_json(resp, backend="GCP Secret Manager")
        payload = data.get("payload")
        encoded = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(encoded, str):
            return None
        try:
            value = base64.b64decode(encoded).decode("utf-8")
        except Exception:  # noqa: BLE001
            raise SecretBackendError(
                "GCP secret payload could not be decoded as text.",
                code="invalid_response",
            ) from None
        return _optional_json_field(value, self.field)


class AzureKeyVaultManager:
    """Azure Key Vault secret retrieval client."""

    def __init__(
        self,
        *,
        vault_url: str = "",
        vault_name: str = "",
        secret_ref: str = "",
        field: str = "",
        token: str | None = None,
        token_env: str = "AZURE_KEY_VAULT_TOKEN",
        api_version: str = "7.4",
        transport: Callable[..., Any] | None = None,
        timeout: float = 15.0,
    ) -> None:
        raw_vault = vault_url or os.environ.get("AZURE_KEY_VAULT_URL", "")
        if not raw_vault:
            name = vault_name or os.environ.get("AZURE_KEY_VAULT_NAME", "")
            raw_vault = f"https://{name}.vault.azure.net" if name else ""
        self.vault_url = raw_vault.rstrip("/")
        self.secret_ref = secret_ref
        self.field = field
        self._token = (
            token
            if token is not None
            else (
                os.environ.get(token_env, "")
                or os.environ.get("AZURE_ACCESS_TOKEN", "")
            )
        )
        self.api_version = api_version or "7.4"
        self._transport = transport or _default_transport
        self.timeout = timeout

    def __repr__(self) -> str:
        return f"AzureKeyVaultManager(vault_url={self.vault_url!r})"

    def resolve(self, name: str) -> str | None:
        if not self.vault_url:
            raise SecretBackendError(
                "Azure Key Vault URL is not configured.", code="missing_config"
            )
        if not self._token:
            raise SecretBackendError(
                "Azure Key Vault access token is not configured.",
                code="missing_credentials",
            )
        ref = (self.secret_ref or name or "").strip()
        if not ref:
            raise SecretBackendError(
                "An Azure secret name is required.", code="missing_reference"
            )
        url = (
            f"{self.vault_url}/secrets/{urllib.parse.quote(ref, safe='')}"
            f"?api-version={urllib.parse.quote(self.api_version, safe='')}"
        )
        try:
            resp = self._transport(
                method="GET",
                url=url,
                headers={
                    "Authorization": f"Bearer {self._token}",
                    "Accept": "application/json",
                },
                body=None,
                timeout=self.timeout,
            )
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise SecretBackendError(
                f"Azure Key Vault request failed with HTTP {exc.code}.",
                code="http_error",
            ) from None
        except Exception as exc:  # noqa: BLE001
            raise SecretBackendError(
                f"Azure Key Vault request failed: {type(exc).__name__}.",
                code="transport_error",
            ) from None
        data = _read_json(resp, backend="Azure Key Vault")
        value = data.get("value")
        if not isinstance(value, str):
            return None
        return _optional_json_field(value, self.field)


def build_secret_manager(
    backend: str,
    *,
    secret_ref: str = "",
    options: dict | None = None,
    transport: Callable[..., Any] | None = None,
):
    """Instantiate a concrete backend from persisted non-secret config."""
    opts = dict(options or {})
    transport = transport or opts.pop("_transport", None)
    backend = (backend or "").upper()
    if backend == "VAULT":
        return VaultSecretManager(
            addr=str(opts.get("addr") or opts.get("vault_addr") or ""),
            mount=str(opts.get("mount") or "secret"),
            token_env=str(opts.get("token_env") or "VAULT_TOKEN"),
            secret_ref=secret_ref,
            field=str(opts.get("field") or ""),
            transport=transport,
        )
    if backend == "AWS_SECRETS_MANAGER":
        return AWSSecretsManager(
            region=str(opts.get("region") or ""),
            secret_ref=secret_ref,
            field=str(opts.get("field") or ""),
            transport=transport,
            endpoint_url=str(opts.get("endpoint_url") or ""),
        )
    if backend == "GCP_SECRET_MANAGER":
        return GCPSecretManager(
            project=str(opts.get("project") or ""),
            secret_ref=secret_ref,
            version=str(opts.get("version") or "latest"),
            field=str(opts.get("field") or ""),
            token_env=str(opts.get("token_env") or "GCP_ACCESS_TOKEN"),
            transport=transport,
        )
    if backend == "AZURE_KEY_VAULT":
        return AzureKeyVaultManager(
            vault_url=str(opts.get("vault_url") or ""),
            vault_name=str(opts.get("vault_name") or ""),
            secret_ref=secret_ref,
            field=str(opts.get("field") or ""),
            token_env=str(opts.get("token_env") or "AZURE_KEY_VAULT_TOKEN"),
            api_version=str(opts.get("api_version") or "7.4"),
            transport=transport,
        )
    raise SecretBackendError(
        f"Unsupported secret backend '{backend}'.", code="unsupported_backend"
    )


__all__ = [
    "AWSSecretsManager",
    "AzureKeyVaultManager",
    "GCPSecretManager",
    "SecretBackendError",
    "VaultSecretManager",
    "build_secret_manager",
]
