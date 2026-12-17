"""Pydantic schemas for the Key Management Agent and `/api/v1/keys` endpoints."""

from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional

from pydantic import BaseModel, Field

from models.encryption_recommendation import EncryptionRecommendationResult, RecommendedAlgorithm


class KeyStatus(str, Enum):
    """Lifecycle state of a managed key record."""

    ACTIVE = "active"
    ROTATED = "rotated"
    REVOKED = "revoked"


class KeyGenerateRequest(BaseModel):
    """Request payload for `POST /api/v1/keys/generate`."""

    file_id: str = Field(min_length=1, max_length=128)
    algorithm: Optional[RecommendedAlgorithm] = None
    recommendation: Optional[EncryptionRecommendationResult] = None
    rsa_key_bits: int = Field(default=2048)
    recipient_public_key_pem: Optional[str] = None


class KeyRotateRequest(BaseModel):
    """Request payload for `POST /api/v1/keys/rotate`."""

    key_id: str = Field(min_length=1, max_length=128)
    rsa_key_bits: Optional[int] = None
    recipient_public_key_pem: Optional[str] = None


class KeyMetadataRecord(BaseModel):
    """Stored key metadata document (never holds plaintext AES keys or plaintext private keys)."""

    key_id: str
    file_id: str
    algorithm: RecommendedAlgorithm
    key_version: int = Field(ge=1)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    rotated_at: Optional[datetime] = None
    status: KeyStatus = KeyStatus.ACTIVE
    rsa_key_bits: Optional[int] = None
    public_key_pem: Optional[str] = None
    protected_aes_key: Optional[Dict[str, str]] = None
    protected_rsa_private_key: Optional[Dict[str, str]] = None
    wrapped_aes_key_b64: Optional[str] = None
    key_protection_algorithm: str = "AES-256-GCM"
    superseded_by: Optional[str] = None
    nonce_count: int = 0
    owner_uid: Optional[str] = None


class KeyMetadataResponse(BaseModel):
    """Public API-safe key metadata (never exposes raw keys or private key material)."""

    key_id: str
    file_id: str
    algorithm: RecommendedAlgorithm
    key_version: int
    created_at: datetime
    rotated_at: Optional[datetime] = None
    status: KeyStatus
    rsa_key_bits: Optional[int] = None
    public_key_pem: Optional[str] = None
    has_protected_key_material: bool = True
    has_wrapped_aes_key: bool = False
    key_protection_algorithm: str = "AES-256-GCM"
    superseded_by: Optional[str] = None
    nonce_count: int = 0
    owner_uid: Optional[str] = None


class KeyRotationResponse(BaseModel):
    """Response returned by `POST /api/v1/keys/rotate`."""

    previous_key_id: str
    previous_version: int
    rotated_key: KeyMetadataResponse


class KeyStatusOverviewResponse(BaseModel):
    """Safe non-secret key management telemetry for monitoring and settings views."""

    agent_id: str = "key_management_agent"
    master_key_configured: bool
    storage_backend: str
    total_keys: int
    active_keys: int
    rotated_keys: int
    latest_key_version: Optional[int] = None
    last_rotation_timestamp: Optional[datetime] = None
    recent_keys: List[KeyMetadataResponse] = Field(default_factory=list)
