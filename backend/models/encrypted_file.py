"""Pydantic schemas for encrypted files, metadata persistence, and encryption/decryption endpoints."""

from datetime import datetime, timezone
from enum import Enum
from typing import List, Optional

from pydantic import BaseModel, Field

from models.agent import WorkflowTrace
from models.encryption_recommendation import EncryptionRecommendationResult, RecommendedAlgorithm
from models.file_analysis import FileAnalysisResult


class StorageStatus(str, Enum):
    """Lifecycle status of an encrypted file managed by SecureStorageAgent."""

    ACTIVE = "active"
    QUARANTINED = "quarantined"
    DELETED = "deleted"


class EncryptedFileMetadata(BaseModel):
    """Metadata record for an encrypted file stored in SecureVault-AI.

    Never contains plaintext encryption keys or plaintext RSA private keys.
    """

    file_id: str
    original_filename: str
    encrypted_filename: str
    algorithm_used: RecommendedAlgorithm
    key_id: str
    key_version: int = Field(ge=1)
    file_size: int = Field(ge=1)
    encrypted_size: int = Field(ge=1)
    mime_type: str
    file_category: str
    sensitivity_level: str
    encryption_timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    nonce: Optional[str] = None
    authentication_tag: Optional[str] = None
    wrapped_aes_key_b64: Optional[str] = None
    ciphertext_sha256: str
    encryption_status: str = "encrypted"

    # Phase 7 Secure Storage metadata fields
    storage_status: StorageStatus = StorageStatus.ACTIVE
    quarantine_reason: Optional[str] = None
    quarantine_timestamp: Optional[datetime] = None
    last_accessed: Optional[datetime] = None
    access_count: int = Field(default=0, ge=0)
    storage_size: int = Field(default=0, ge=0)
    owner_uid: Optional[str] = None


class FileEncryptionResponse(BaseModel):
    """Response returned by `POST /api/v1/encryption/encrypt`."""

    encryption_performed: bool = True
    metadata: EncryptedFileMetadata
    analysis: FileAnalysisResult
    recommendation: EncryptionRecommendationResult
    workflow_trace: Optional[WorkflowTrace] = None


class DecryptFileRequest(BaseModel):
    """Request payload for `POST /api/v1/encryption/decrypt`."""

    file_id: str = Field(min_length=1, max_length=128)


class EncryptedFileListResponse(BaseModel):
    """List of encrypted file metadata records."""

    count: int
    files: List[EncryptedFileMetadata] = Field(default_factory=list)
