"""Key Management endpoints for SecureVault-AI API v1.

No endpoint in this module ever returns raw AES keys or RSA private keys.
"""

from fastapi import APIRouter, Depends, Request, status

from agents.key_management_agent import KeyManagementAgent
from agents.registry import get_agent_registry
from app.config import get_settings
from authentication.firebase_auth import AuthenticatedUser, get_authorized_vault_user
from utils.rate_limiter import enforce_rate_limit
from models.key_management import (
    KeyGenerateRequest,
    KeyMetadataResponse,
    KeyRotateRequest,
    KeyRotationResponse,
    KeyStatusOverviewResponse,
)

router = APIRouter(prefix="/keys", tags=["Key Management"])


def _get_key_agent() -> KeyManagementAgent:
    agent = get_agent_registry().get("key_management_agent")
    if not isinstance(agent, KeyManagementAgent):  # pragma: no cover - defensive guard
        return KeyManagementAgent()
    return agent


@router.get("/status", response_model=KeyStatusOverviewResponse, summary="Get non-secret key management status")
async def get_key_management_status(
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> KeyStatusOverviewResponse:
    """Return safe key generation, version, and rotation summary without exposing key material."""
    return _get_key_agent().get_status_overview(actor_uid=current_user.uid)


@router.post(
    "/generate",
    response_model=KeyMetadataResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Generate protected key material for a file",
)
async def generate_key(
    request: Request,
    payload: KeyGenerateRequest,
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> KeyMetadataResponse:
    """Generate protected key material from an explicit algorithm or EncryptionRecommendationResult."""
    enforce_rate_limit(
        request,
        bucket="key_generate",
        limit=get_settings().rate_limit_key_ops_per_minute,
        actor_uid=current_user.uid,
    )
    return _get_key_agent().generate_keys(
        file_id=payload.file_id,
        algorithm=payload.algorithm,
        recommendation=payload.recommendation,
        rsa_key_bits=payload.rsa_key_bits,
        recipient_public_key_pem=payload.recipient_public_key_pem,
        owner_uid=current_user.uid,
    )


@router.post("/rotate", response_model=KeyRotationResponse, summary="Rotate an active key to a new version")
async def rotate_key(
    request: Request,
    payload: KeyRotateRequest,
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> KeyRotationResponse:
    """Rotate an active key to the next version while marking the previous key rotated."""
    enforce_rate_limit(
        request,
        bucket="key_rotate",
        limit=get_settings().rate_limit_key_ops_per_minute,
        actor_uid=current_user.uid,
    )
    return _get_key_agent().rotate_key(
        key_id=payload.key_id,
        rsa_key_bits=payload.rsa_key_bits,
        recipient_public_key_pem=payload.recipient_public_key_pem,
        actor_uid=current_user.uid,
    )


@router.get("/{key_id}/metadata", response_model=KeyMetadataResponse, summary="Inspect safe key metadata")
async def get_key_metadata(
    key_id: str,
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> KeyMetadataResponse:
    """Return non-secret metadata for a managed key ID."""
    return _get_key_agent().get_key_metadata(key_id, actor_uid=current_user.uid)
