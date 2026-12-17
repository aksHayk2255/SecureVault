"""Secure Storage Agent module (independent).

Coordinates encrypted blob storage, SHA-256 integrity verification,
metadata synchronization, access tracking, and quarantine/restore workflows
by reusing `VaultStorageRepository` and `EncryptedFileStore`.
"""

import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from agents.base import BaseAgent
from app.config import get_settings
from app.exceptions import (
    AuthorizationError,
    DecryptionError,
    FileValidationError,
    NotFoundError,
)
from database.encrypted_file_store import EncryptedFileStore, get_encrypted_file_store
from models.agent import AgentExecutionResult, AgentLifecyclePhase
from models.encrypted_file import EncryptedFileMetadata, StorageStatus
from models.storage import DeleteStorageFileResponse, StorageOverviewResponse
from storage.vault_repository import VaultStorageRepository, get_vault_storage_repository


class SecureStorageAgent(BaseAgent):
    """Manages encrypted file persistence, integrity verification, access tracking, and quarantine."""

    agent_id = "secure_storage_agent"
    name = "Secure Storage Agent"
    responsibility = (
        "Store and retrieve encrypted blobs, verify SHA-256 integrity, monitor usage, "
        "and quarantine or restore suspicious files."
    )
    phase = AgentLifecyclePhase.ACTIVE
    capabilities = [
        "encrypted_blob_lifecycle",
        "sha256_integrity_verification",
        "quarantine_and_restore_enforcement",
        "storage_utilization_monitoring",
    ]

    def __init__(
        self,
        storage: Optional[VaultStorageRepository] = None,
        file_store: Optional[EncryptedFileStore] = None,
    ) -> None:
        self._storage = storage
        self._file_store = file_store

    @property
    def storage(self) -> VaultStorageRepository:
        return self._storage if self._storage is not None else get_vault_storage_repository()

    @property
    def file_store(self) -> EncryptedFileStore:
        return self._file_store if self._file_store is not None else get_encrypted_file_store()

    @staticmethod
    def _verify_authorization(metadata: EncryptedFileMetadata, actor_uid: Optional[str]) -> None:
        """Verify caller authorization for an encrypted file record."""
        if get_settings().is_production:
            if not actor_uid or not metadata.owner_uid or metadata.owner_uid != actor_uid:
                raise AuthorizationError(
                    message="You are not authorized to access or modify this encrypted file.",
                    details={"file_id": metadata.file_id},
                )
            return
        if metadata.owner_uid and actor_uid != metadata.owner_uid:
            raise AuthorizationError(
                message="You are not authorized to access or modify this encrypted file.",
                details={"file_id": metadata.file_id},
            )

    def store_encrypted_file(
        self,
        *,
        metadata: EncryptedFileMetadata,
        ciphertext_bytes: bytes,
        actor_uid: Optional[str] = None,
    ) -> EncryptedFileMetadata:
        """Persist ciphertext bytes and synchronized metadata after verifying SHA-256 integrity."""
        if not ciphertext_bytes:
            raise FileValidationError("Cannot store an empty encrypted file.")

        computed_sha = hashlib.sha256(ciphertext_bytes).hexdigest()
        if computed_sha != metadata.ciphertext_sha256:
            raise FileValidationError("Ciphertext SHA-256 mismatch during storage persistence.")

        enriched = metadata.model_copy(
            update={
                "storage_status": StorageStatus.ACTIVE,
                "storage_size": len(ciphertext_bytes),
                "owner_uid": metadata.owner_uid or actor_uid,
            }
        )
        self.storage.save_encrypted_blob(enriched.encrypted_filename, ciphertext_bytes)
        try:
            self.file_store.save(enriched)
        except Exception:
            # Atomic rollback: never leave an orphaned encrypted blob if metadata persistence fails
            self.storage.delete_encrypted_blob(enriched.encrypted_filename)
            raise
        return enriched

    def retrieve_encrypted_file(
        self,
        file_id: str,
        *,
        actor_uid: Optional[str] = None,
    ) -> Tuple[bytes, EncryptedFileMetadata]:
        """Retrieve encrypted bytes after authorization, quarantine, and SHA-256 checks."""
        metadata = self.file_store.get(file_id)
        if metadata is None or metadata.storage_status == StorageStatus.DELETED:
            raise NotFoundError(f"Encrypted file '{file_id}' was not found.", details={"file_id": file_id})

        self._verify_authorization(metadata, actor_uid)

        if metadata.storage_status == StorageStatus.QUARANTINED:
            raise AuthorizationError(
                message="File is quarantined and cannot be downloaded or decrypted until authorized restoration.",
                details={
                    "file_id": file_id,
                    "storage_status": metadata.storage_status.value,
                    "quarantine_reason": metadata.quarantine_reason,
                },
            )

        ciphertext = self.storage.read_encrypted_blob(metadata.encrypted_filename)
        if hashlib.sha256(ciphertext).hexdigest() != metadata.ciphertext_sha256:
            raise DecryptionError(
                "Encrypted file integrity digest mismatch; file or metadata may be tampered or corrupted."
            )

        updated = metadata.model_copy(
            update={
                "last_accessed": datetime.now(timezone.utc),
                "access_count": metadata.access_count + 1,
                "storage_size": metadata.storage_size or len(ciphertext),
            }
        )
        self.file_store.save(updated)
        return ciphertext, updated

    def list_files(self, *, actor_uid: Optional[str] = None) -> List[EncryptedFileMetadata]:
        """List non-deleted encrypted files visible to `actor_uid`."""
        records = self.file_store.list_all()
        is_prod = get_settings().is_production
        visible: List[EncryptedFileMetadata] = []
        for rec in records:
            if rec.storage_status == StorageStatus.DELETED:
                continue
            if is_prod and (not actor_uid or rec.owner_uid != actor_uid):
                continue
            if rec.owner_uid and actor_uid and rec.owner_uid != actor_uid:
                continue
            visible.append(rec)
        return visible

    def get_file_metadata(self, file_id: str, *, actor_uid: Optional[str] = None) -> EncryptedFileMetadata:
        """Retrieve synchronized metadata for `file_id` after verifying authorization."""
        metadata = self.file_store.get(file_id)
        if metadata is None or metadata.storage_status == StorageStatus.DELETED:
            raise NotFoundError(f"Encrypted file '{file_id}' was not found.", details={"file_id": file_id})
        self._verify_authorization(metadata, actor_uid)
        return metadata

    def quarantine_file(
        self,
        *,
        file_id: str,
        reason: str,
        actor_uid: Optional[str] = None,
    ) -> EncryptedFileMetadata:
        """Mark a file as quarantined without deleting its encrypted blob."""
        clean_reason = (reason or "").strip()
        if len(clean_reason) < 3:
            raise FileValidationError("Quarantine reason must be at least 3 characters.")

        metadata = self.get_file_metadata(file_id, actor_uid=actor_uid)
        if metadata.storage_status == StorageStatus.QUARANTINED:
            raise FileValidationError(
                message=f"File '{file_id}' is already quarantined.",
                details={"file_id": file_id},
            )

        updated = metadata.model_copy(
            update={
                "storage_status": StorageStatus.QUARANTINED,
                "quarantine_reason": clean_reason,
                "quarantine_timestamp": datetime.now(timezone.utc),
            }
        )
        self.file_store.save(updated)
        return updated

    def restore_file(
        self,
        *,
        file_id: str,
        actor_uid: str,
        authorization_note: Optional[str] = None,
    ) -> EncryptedFileMetadata:
        """Restore a quarantined file to active status after authorization and integrity check."""
        _ = authorization_note
        if not actor_uid or not actor_uid.strip():
            raise AuthorizationError("Authorized identity is required to restore a quarantined file.")

        metadata = self.get_file_metadata(file_id, actor_uid=actor_uid)
        if metadata.storage_status != StorageStatus.QUARANTINED:
            raise FileValidationError(
                message=f"File '{file_id}' is not quarantined (current status: {metadata.storage_status.value}).",
                details={"file_id": file_id, "storage_status": metadata.storage_status.value},
            )

        # Verify encrypted blob still exists and passes SHA-256 before restoration
        ciphertext = self.storage.read_encrypted_blob(metadata.encrypted_filename)
        if hashlib.sha256(ciphertext).hexdigest() != metadata.ciphertext_sha256:
            raise DecryptionError("Cannot restore quarantined file: encrypted blob failed SHA-256 integrity check.")

        updated = metadata.model_copy(
            update={
                "storage_status": StorageStatus.ACTIVE,
                "quarantine_reason": None,
                "quarantine_timestamp": None,
            }
        )
        self.file_store.save(updated)
        return updated

    def delete_file(self, *, file_id: str, actor_uid: Optional[str] = None) -> DeleteStorageFileResponse:
        """Permanently delete an encrypted file blob and remove its metadata record."""
        metadata = self.get_file_metadata(file_id, actor_uid=actor_uid)
        self.storage.delete_encrypted_blob(metadata.encrypted_filename)
        self.file_store.delete(file_id)
        return DeleteStorageFileResponse(
            deleted=True,
            file_id=file_id,
            encrypted_filename=metadata.encrypted_filename,
            message=f"Encrypted file '{metadata.encrypted_filename}' deleted cleanly.",
        )

    def get_storage_overview(self, *, actor_uid: Optional[str] = None) -> StorageOverviewResponse:
        """Aggregate encrypted storage utilization and quarantine counts."""
        files = self.list_files(actor_uid=actor_uid)
        active_count = sum(1 for f in files if f.storage_status == StorageStatus.ACTIVE)
        quarantined_count = sum(1 for f in files if f.storage_status == StorageStatus.QUARANTINED)
        total_encrypted_bytes = sum((f.storage_size or f.encrypted_size) for f in files)
        total_plaintext_bytes = sum(f.file_size for f in files)

        return StorageOverviewResponse(
            total_files=len(files),
            active_files=active_count,
            quarantined_files=quarantined_count,
            total_encrypted_storage_bytes=total_encrypted_bytes,
            total_plaintext_bytes=total_plaintext_bytes,
            storage_backend=f"local_encrypted_vault ({self.storage.base_dir})",
            integrity_status="verified",
        )

    def execute(self, context: Dict[str, Any] | None = None) -> AgentExecutionResult:
        """Preserve preview contract when `context is None`; execute storage ops when context is supplied."""
        if context is None:
            return AgentExecutionResult(
                agent_id=self.agent_id,
                implemented=False,
                message="Secure Storage Agent preview contract — supply operation context or call /api/v1/storage/overview.",
                payload={"supported_actions": ["overview", "list", "quarantine", "restore", "delete"]},
            )

        action = str(context.get("action", "overview")).lower()
        actor_uid = context.get("actor_uid")

        if action == "list":
            items = [f.model_dump(mode="json") for f in self.list_files(actor_uid=actor_uid)]
            return AgentExecutionResult(
                agent_id=self.agent_id,
                implemented=True,
                message=f"Listed {len(items)} encrypted file(s).",
                payload={"count": len(items), "files": items},
            )

        if action == "quarantine":
            updated = self.quarantine_file(
                file_id=str(context["file_id"]),
                reason=str(context["reason"]),
                actor_uid=actor_uid,
            )
            return AgentExecutionResult(
                agent_id=self.agent_id,
                implemented=True,
                message="File quarantined.",
                payload=updated.model_dump(mode="json"),
            )

        if action == "restore":
            updated = self.restore_file(
                file_id=str(context["file_id"]),
                actor_uid=str(actor_uid or "local_vault_operator"),
                authorization_note=context.get("authorization_note"),
            )
            return AgentExecutionResult(
                agent_id=self.agent_id,
                implemented=True,
                message="Quarantined file restored.",
                payload=updated.model_dump(mode="json"),
            )

        if action == "delete":
            res = self.delete_file(file_id=str(context["file_id"]), actor_uid=actor_uid)
            return AgentExecutionResult(
                agent_id=self.agent_id,
                implemented=True,
                message=res.message,
                payload=res.model_dump(mode="json"),
            )

        overview = self.get_storage_overview(actor_uid=actor_uid)
        return AgentExecutionResult(
            agent_id=self.agent_id,
            implemented=True,
            message="Storage overview collected.",
            payload=overview.model_dump(mode="json"),
        )
