"""Pydantic schemas for Secure Storage Agent and `/api/v1/storage` endpoints."""

from typing import List, Optional

from pydantic import BaseModel, Field

from models.encrypted_file import EncryptedFileMetadata


class QuarantineRequest(BaseModel):
    """Request body for `POST /api/v1/storage/{file_id}/quarantine`."""

    reason: str = Field(min_length=3, max_length=500)


class RestoreRequest(BaseModel):
    """Request body for `POST /api/v1/storage/{file_id}/restore`."""

    authorization_note: Optional[str] = Field(default=None, max_length=300)


class StorageOverviewResponse(BaseModel):
    """Aggregate storage and quarantine telemetry returned by `GET /api/v1/storage/overview`."""

    agent_id: str = "secure_storage_agent"
    total_files: int = 0
    active_files: int = 0
    quarantined_files: int = 0
    total_encrypted_storage_bytes: int = 0
    total_plaintext_bytes: int = 0
    storage_backend: str = "local_encrypted_vault"
    integrity_status: str = "verified"


class StorageFileListResponse(BaseModel):
    """Response returned by `GET /api/v1/storage/files`."""

    count: int
    files: List[EncryptedFileMetadata] = Field(default_factory=list)


class DeleteStorageFileResponse(BaseModel):
    """Response returned by `DELETE /api/v1/storage/{file_id}`."""

    deleted: bool = True
    file_id: str
    encrypted_filename: str
    message: str
