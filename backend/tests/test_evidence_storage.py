import hashlib
import pytest

from apps.evidence.storage import (
    EvidenceIntegrityError,
    EvidenceStorageError,
    LocalEvidenceStorage,
)

def test_save_and_verify_evidence_integrity(tmp_path):
    storage = LocalEvidenceStorage(base_dir=tmp_path)
    payload = '{"url": "https://example.local", "status": 200}\n'
    expected_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()

    artifact = storage.save_text(
        engagement_slug="acme-web",
        text=payload,
        media_type="application/x-ndjson",
    )

    assert artifact.sha256 == expected_hash
    assert artifact.size_bytes == len(payload.encode("utf-8"))

    # Valid read passes integrity check
    raw = storage.read_bytes(artifact.storage_ref, expected_sha256=expected_hash)
    assert raw.decode("utf-8") == payload

    # Tampered hash raises EvidenceIntegrityError
    with pytest.raises(EvidenceIntegrityError, match="SHA-256 mismatch"):
        storage.read_bytes(artifact.storage_ref, expected_sha256="0" * 64)

def test_evidence_cannot_be_overwritten_or_traversed(tmp_path):
    storage = LocalEvidenceStorage(base_dir=tmp_path)

    storage.save_bytes(
        engagement_slug="acme-web",
        data=b"original-capture",
        evidence_id="fixed-id-123",
    )

    with pytest.raises(EvidenceStorageError, match="cannot be overwritten"):
        storage.save_bytes(
            engagement_slug="acme-web",
            data=b"modified-capture",
            evidence_id="fixed-id-123",
        )

    with pytest.raises(EvidenceStorageError, match="escapes evidence directory"):
        storage.read_bytes("../outside.bin")

