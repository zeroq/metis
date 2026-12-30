import hashlib
import shutil
import uuid
from dataclasses import dataclass
from pathlib import Path

from django.conf import settings


class EvidenceStorageError(Exception):
    """Base exception for evidence storage operations."""

class EvidenceIntegrityError(EvidenceStorageError):
    """Raised when stored evidence fails SHA-256 verification."""

@dataclass(frozen=True)
class StoredArtifact:
    evidence_id: str
    storage_ref: str
    sha256: str
    size_bytes: int
    media_type: str

class LocalEvidenceStorage:
    """Append-only local filesystem storage for raw evidence binaries and tool outputs."""

    def __init__(self, base_dir: Path | None = None) -> None:
        self.base_dir = (base_dir or settings.METIS_EVIDENCE_DIR).resolve()
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def _resolve_ref(self, storage_ref: str) -> Path:
        if not storage_ref or storage_ref.strip() != storage_ref:
            raise EvidenceStorageError("Storage reference must be a non-empty trimmed string.")

        candidate = Path(storage_ref)
        if candidate.is_absolute():
            raise EvidenceStorageError(f"Absolute storage references are forbidden: {storage_ref}")

        resolved = (self.base_dir / candidate).resolve()
        try:
            rel = resolved.relative_to(self.base_dir)
        except ValueError as exc:
            raise EvidenceStorageError(
                f"Storage reference escapes evidence directory: {storage_ref}"
            ) from exc

        if rel == Path("."):
            raise EvidenceStorageError("Storage reference cannot point to root directory.")

        return resolved

    def save_bytes(
        self,
        *,
        engagement_slug: str,
        data: bytes,
        media_type: str = "application/octet-stream",
        evidence_id: str | None = None,
    ) -> StoredArtifact:
        """Persist immutable evidence bytes and compute SHA-256 digest."""
        if not engagement_slug or "/" in engagement_slug or ".." in engagement_slug:
            raise EvidenceStorageError(f"Invalid engagement slug: {engagement_slug}")

        art_id = evidence_id or str(uuid.uuid4())
        if "/" in art_id or "\\" in art_id or ".." in art_id or art_id.strip() != art_id:
            raise EvidenceStorageError(f"Invalid evidence ID: {art_id}")

        digest = hashlib.sha256(data).hexdigest()
        size_bytes = len(data)

        # Partition by engagement and deterministic shard of art_id (independent of content!)
        shard = hashlib.sha256(art_id.encode("utf-8")).hexdigest()[:2]
        storage_ref = f"{engagement_slug}/{shard}/{art_id}.bin"
        target_path = self._resolve_ref(storage_ref)

        target_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            # Write atomically via exclusive creation ('xb') to guarantee immutability
            with target_path.open("xb") as f:
                f.write(data)
        except FileExistsError as exc:
            raise EvidenceStorageError(
                f"Evidence artifact already exists and cannot be overwritten: {storage_ref}"
            ) from exc

        return StoredArtifact(
            evidence_id=art_id,
            storage_ref=storage_ref,
            sha256=digest,
            size_bytes=size_bytes,
            media_type=media_type,
        )

    def save_text(
        self,
        *,
        engagement_slug: str,
        text: str,
        media_type: str = "text/plain; charset=utf-8",
        evidence_id: str | None = None,
    ) -> StoredArtifact:
        """Convenience wrapper for UTF-8 tool outputs and logs."""
        return self.save_bytes(
            engagement_slug=engagement_slug,
            data=text.encode("utf-8"),
            media_type=media_type,
            evidence_id=evidence_id,
        )

    def delete_engagement_data(self, engagement_slug: str) -> bool:
        """Remove every stored evidence file for a permanently deleted engagement.

        This is a hard-delete operation used only after authorization,
        confirmation, and legal-hold/active-work checks. Returns ``True`` when
        an engagement directory was removed, ``False`` when none existed.
        """
        if (
            not engagement_slug
            or engagement_slug.strip() != engagement_slug
            or "/" in engagement_slug
            or "\\" in engagement_slug
            or ".." in engagement_slug
        ):
            raise EvidenceStorageError(f"Invalid engagement slug: {engagement_slug}")

        candidate = self.base_dir / engagement_slug
        if candidate.is_symlink():
            raise EvidenceStorageError(
                f"Refusing to delete symlinked evidence path: {engagement_slug}"
            )
        resolved = candidate.resolve()
        try:
            rel = resolved.relative_to(self.base_dir)
        except ValueError as exc:
            raise EvidenceStorageError(
                f"Engagement evidence path escapes evidence directory: {engagement_slug}"
            ) from exc
        if rel == Path("."):
            raise EvidenceStorageError("Refusing to delete the evidence root directory.")
        if not resolved.exists():
            return False
        if not resolved.is_dir():
            raise EvidenceStorageError(
                f"Engagement evidence path is not a directory: {engagement_slug}"
            )
        shutil.rmtree(resolved)
        return True

    def delete_bytes(self, storage_ref: str, expected_sha256: str | None = None) -> None:
        """Delete a controlled-purge artifact after optional integrity check.

        Normal evidence operations are append-only; this method is only
        called by the owner-guarded retention/purge service after integrity
        verification and approval checks (AGENTS.md §7.3).
        """
        target_path = self._resolve_ref(storage_ref)
        if not target_path.is_file():
            raise FileNotFoundError(f"Evidence artifact not found: {storage_ref}")
        if expected_sha256 is not None:
            content = target_path.read_bytes()
            actual_sha256 = hashlib.sha256(content).hexdigest()
            if actual_sha256 != expected_sha256:
                raise EvidenceIntegrityError(
                    f"SHA-256 mismatch for {storage_ref}: expected "
                    f"{expected_sha256}, got {actual_sha256}"
                )
        try:
            target_path.unlink()
        except FileNotFoundError as exc:
            raise FileNotFoundError(
                f"Evidence artifact not found: {storage_ref}"
            ) from exc

    def read_bytes(self, storage_ref: str, expected_sha256: str | None = None) -> bytes:
        """Read stored evidence and optionally verify its SHA-256 integrity."""
        target_path = self._resolve_ref(storage_ref)
        if not target_path.is_file():
            raise FileNotFoundError(f"Evidence artifact not found: {storage_ref}")

        content = target_path.read_bytes()
        if expected_sha256 is not None:
            actual_sha256 = hashlib.sha256(content).hexdigest()
            if actual_sha256 != expected_sha256:
                raise EvidenceIntegrityError(
                    f"SHA-256 mismatch for {storage_ref}: expected {expected_sha256}, got {actual_sha256}"
                )

        return content

