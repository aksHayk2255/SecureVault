"""Vault overview, upload-and-encrypt, and live multi-agent dashboard endpoints for SecureVault-AI API v1."""

from typing import Optional

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile, status

from agents.orchestrator import get_agent_orchestrator
from agents.registry import get_agent_registry
from app.config import get_settings
from app.exceptions import FileTooLargeError, FileValidationError
from authentication.firebase_auth import AuthenticatedUser, get_authorized_vault_user, get_optional_user
from models.encrypted_file import FileEncryptionResponse
from models.vault import SecurityActivitySummary, VaultDashboardResponse, VaultOverviewResponse
from utils.rate_limiter import enforce_rate_limit
from utils.validators import resolve_client_ip

router = APIRouter(prefix="/vault", tags=["Vault"])


@router.get("/overview", response_model=VaultOverviewResponse, summary="Get vault capability overview")
async def get_vault_overview(
    current_user: Optional[AuthenticatedUser] = Depends(get_optional_user),
) -> VaultOverviewResponse:
    """Return vault capabilities and registered agent count."""
    _ = current_user
    registry = get_agent_registry()
    return VaultOverviewResponse(
        registered_agents=registry.count(),
        security_activity=SecurityActivitySummary(),
    )


@router.get("/dashboard", response_model=VaultDashboardResponse, summary="Get live multi-agent dashboard telemetry")
async def get_vault_dashboard(
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> VaultDashboardResponse:
    """Return live aggregated metrics across all seven SecureVault-AI agents."""
    return get_agent_orchestrator().get_dashboard_summary(user=current_user)


@router.post(
    "/files",
    response_model=FileEncryptionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload, confirm encryption, and store encrypted file via multi-agent orchestrator",
)
async def upload_and_encrypt_vault_file(
    request: Request,
    file: UploadFile = File(...),
    confirm_encryption: bool = Form(False),
    intended_for_sharing: bool = Form(False),
    small_payload_key_wrap_only: bool = Form(False),
    rsa_key_bits: int = Form(2048),
    recipient_public_key_pem: Optional[str] = Form(None),
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> FileEncryptionResponse:
    """Delegate authenticated vault file upload to the centralized encryption and storage workflow."""
    if not confirm_encryption:
        raise FileValidationError(
            message="Encryption confirmation (`confirm_encryption=true`) is required before storing files.",
            details={"confirm_encryption": False},
        )

    settings = get_settings()
    enforce_rate_limit(
        request,
        bucket="file_encrypt",
        limit=settings.rate_limit_file_crypto_per_minute,
        actor_uid=current_user.uid,
    )
    max_bytes = settings.max_upload_size_mb * 1024 * 1024
    content = await file.read(max_bytes + 1)
    if len(content) > max_bytes:
        raise FileTooLargeError(
            message=f"Uploaded file exceeds maximum allowed size of {settings.max_upload_size_mb} MB.",
            details={"max_upload_size_mb": settings.max_upload_size_mb},
        )

    client_ip = resolve_client_ip(request)
    return get_agent_orchestrator().orchestrate_file_encryption(
        user=current_user,
        filename=file.filename or "",
        content=content,
        declared_mime_type=file.content_type,
        intended_for_sharing=intended_for_sharing,
        small_payload_key_wrap_only=small_payload_key_wrap_only,
        rsa_key_bits=rsa_key_bits,
        recipient_public_key_pem=recipient_public_key_pem,
        client_ip=client_ip,
        max_size_bytes=max_bytes,
    )
