"""Storage repository for encrypted file blobs (never writes plaintext files)."""

import re
from pathlib import Path
from typing import Optional, Tuple

from app.config import Settings, get_settings
from app.exceptions import FileValidationError, NotFoundError

_SAFE_BLOB_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,200}$")


class VaultStorageRepository:
    """Manages encrypted object storage without persisting plaintext files or overwriting blobs."""

    def __init__(self, settings: Optional[Settings] = None) -> None:
        self._settings = settings or get_settings()
        self._base_dir = Path(self._settings.local_vault_storage_dir)

    @property
    def base_dir(self) -> Path:
        return Path(self._settings.local_vault_storage_dir)

    def _resolve_safe_blob_path(self, encrypted_filename: str) -> Path:
        cleaned = (encrypted_filename or "").strip()
        if not cleaned or not _SAFE_BLOB_NAME_RE.match(cleaned) or ".." in cleaned:
            raise FileValidationError(
                message="Invalid encrypted blob filename.",
                details={"encrypted_filename": encrypted_filename},
            )
        base = self.base_dir.resolve()
        candidate = (base / cleaned).resolve()
        if candidate.parent != base:
            raise FileValidationError("Path traversal attempt detected in encrypted blob filename.")
        return candidate

    def save_encrypted_blob(self, encrypted_filename: str, ciphertext_bytes: bytes) -> Path:
        """Persist encrypted ciphertext bytes using exclusive file creation (never overwrites)."""
        if not ciphertext_bytes:
            raise FileValidationError("Cannot persist an empty encrypted blob.")
        target = self._resolve_safe_blob_path(encrypted_filename)
        target.parent.mkdir(parents=True, exist_ok=True)

        try:
            with target.open("xb") as handle:
                handle.write(ciphertext_bytes)
        except FileExistsError as exc:
            raise FileValidationError(
                message=f"Encrypted blob '{encrypted_filename}' already exists; overwrite is forbidden.",
                details={"encrypted_filename": encrypted_filename},
            ) from exc
        return target

    def read_encrypted_blob(self, encrypted_filename: str) -> bytes:
        """Read encrypted ciphertext bytes for an existing blob."""
        target = self._resolve_safe_blob_path(encrypted_filename)
        if not target.is_file():
            raise NotFoundError(
                message=f"Encrypted file blob '{encrypted_filename}' was not found.",
                details={"encrypted_filename": encrypted_filename},
            )
        return target.read_bytes()

    def delete_encrypted_blob(self, encrypted_filename: str) -> None:
        """Delete an encrypted blob if present."""
        target = self._resolve_safe_blob_path(encrypted_filename)
        if target.is_file():
            target.unlink()

    def health_status(self) -> Tuple[str, str]:
        """Report local/cloud vault storage readiness."""
        bucket = self._settings.firebase_storage_bucket.strip()
        mode = f"local_dir={self.base_dir}" + (f", bucket={bucket}" if bucket else "")
        return "healthy", f"Storage foundation ready ({mode})"


_repo: Optional[VaultStorageRepository] = None


def get_vault_storage_repository() -> VaultStorageRepository:
    """Return singleton VaultStorageRepository."""
    global _repo
    if _repo is None:
        _repo = VaultStorageRepository()
    return _repo
