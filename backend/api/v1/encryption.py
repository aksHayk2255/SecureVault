"""Encryption recommendation, file encryption, and authenticated decryption endpoints."""

from typing import Optional

from fastapi import APIRouter, Depends, File, Form, Request, Response, UploadFile, status

from agents.encryption_recommendation_agent import EncryptionRecommendationAgent
from agents.file_analysis_agent import FileAnalysisAgent
from agents.orchestrator import get_agent_orchestrator
from agents.registry import get_agent_registry
from agents.secure_storage_agent import SecureStorageAgent
from app.config import get_settings
from app.exceptions import FileTooLargeError
from authentication.firebase_auth import AuthenticatedUser, get_authorized_vault_user
from utils.rate_limiter import enforce_rate_limit
from utils.validators import resolve_client_ip, sanitize_filename
from models.encrypted_file import (
    DecryptFileRequest,
    EncryptedFileListResponse,
    EncryptedFileMetadata,
    FileEncryptionResponse,
)
from models.encryption_recommendation import (
    EncryptionRecommendationRequest,
    EncryptionRecommendationResult,
    EncryptionRecommendationWorkflowResponse,
)

router = APIRouter(prefix="/encryption", tags=["Encryption"])


@router.post(
    "/recommend",
    response_model=EncryptionRecommendationWorkflowResponse,
    summary="Analyze an uploaded file and recommend an encryption scheme",
)
async def recommend_for_uploaded_file(
    file: UploadFile = File(...),
    intended_for_sharing: bool = Form(False),
    small_payload_key_wrap_only: bool = Form(False),
) -> EncryptionRecommendationWorkflowResponse:
    """Analyze an uploaded file and return a recommendation without encrypting it."""
    settings = get_settings()
    max_bytes = settings.max_upload_size_mb * 1024 * 1024

    content = await file.read(max_bytes + 1)
    if len(content) > max_bytes:
        raise FileTooLargeError(
            message=f"Uploaded file exceeds maximum allowed size of {settings.max_upload_size_mb} MB.",
            details={"max_upload_size_mb": settings.max_upload_size_mb},
        )

    registry = get_agent_registry()
    analysis_agent = registry.get("file_analysis_agent")
    if not isinstance(analysis_agent, FileAnalysisAgent):  # pragma: no cover - defensive guard
        analysis_agent = FileAnalysisAgent()

    rec_agent = registry.get("encryption_recommendation_agent")
    if not isinstance(rec_agent, EncryptionRecommendationAgent):  # pragma: no cover - defensive guard
        rec_agent = EncryptionRecommendationAgent()

    analysis = analysis_agent.analyze(
        filename=file.filename or "",
        content=content,
        declared_mime_type=file.content_type,
        max_size_bytes=max_bytes,
    )
    recommendation = rec_agent.recommend(
        analysis=analysis,
        intended_for_sharing=intended_for_sharing,
        small_payload_key_wrap_only=small_payload_key_wrap_only,
    )

    return EncryptionRecommendationWorkflowResponse(
        analysis_agent_id=analysis_agent.agent_id,
        recommendation_agent_id=rec_agent.agent_id,
        encryption_performed=False,
        analysis=analysis,
        recommendation=recommendation,
    )


@router.post(
    "/recommend-from-analysis",
    response_model=EncryptionRecommendationResult,
    summary="Generate an encryption recommendation from an existing FileAnalysisResult",
)
async def recommend_from_existing_analysis(
    payload: EncryptionRecommendationRequest,
) -> EncryptionRecommendationResult:
    """Accept an existing validated FileAnalysisResult and return a deterministic recommendation."""
    registry = get_agent_registry()
    rec_agent = registry.get("encryption_recommendation_agent")
    if not isinstance(rec_agent, EncryptionRecommendationAgent):  # pragma: no cover - defensive guard
        rec_agent = EncryptionRecommendationAgent()

    return rec_agent.recommend(
        analysis=payload.analysis,
        intended_for_sharing=payload.intended_for_sharing,
        small_payload_key_wrap_only=payload.small_payload_key_wrap_only,
    )


@router.post(
    "/encrypt",
    response_model=FileEncryptionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Analyze, recommend, generate protected keys, and encrypt an uploaded file",
)
async def encrypt_uploaded_file(
    request: Request,
    file: UploadFile = File(...),
    intended_for_sharing: bool = Form(False),
    small_payload_key_wrap_only: bool = Form(False),
    rsa_key_bits: int = Form(2048),
    recipient_public_key_pem: Optional[str] = Form(None),
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> FileEncryptionResponse:
    """Execute full FileAnalysis -> Recommendation -> KeyManagement -> Encryption workflow."""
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

    orchestrator = get_agent_orchestrator()
    return orchestrator.orchestrate_file_encryption(
        user=current_user,
        filename=file.filename or "",
        content=content,
        declared_mime_type=file.content_type,
        intended_for_sharing=intended_for_sharing,
        small_payload_key_wrap_only=small_payload_key_wrap_only,
        rsa_key_bits=rsa_key_bits,
        recipient_public_key_pem=recipient_public_key_pem,
        client_ip=resolve_client_ip(request),
        max_size_bytes=max_bytes,
    )


@router.post(
    "/decrypt",
    summary="Verify authentication and decrypt an encrypted file",
)
async def decrypt_stored_file(
    request: Request,
    payload: DecryptFileRequest,
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> Response:
    """Authenticate, decrypt in memory, and return the recovered original file."""
    enforce_rate_limit(
        request,
        bucket="file_decrypt",
        limit=get_settings().rate_limit_file_crypto_per_minute,
        actor_uid=current_user.uid,
    )
    orchestrator = get_agent_orchestrator()
    client_ip = resolve_client_ip(request)
    plaintext, metadata, trace = orchestrator.orchestrate_file_decryption(
        user=current_user,
        file_id=payload.file_id,
        client_ip=client_ip,
    )

    safe_download_name = sanitize_filename(metadata.original_filename)
    return Response(
        content=plaintext,
        media_type=metadata.mime_type or "application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_download_name}"',
            "X-File-Id": metadata.file_id,
            "X-Algorithm-Used": metadata.algorithm_used.value,
            "X-Key-Id": metadata.key_id,
            "X-Trace-Id": trace.trace_id,
        },
    )


@router.get(
    "/files",
    response_model=EncryptedFileListResponse,
    summary="List encrypted file metadata records",
)
async def list_encrypted_files(
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> EncryptedFileListResponse:
    """Return all encrypted file metadata records (never exposes plaintext keys)."""
    storage_agent = get_agent_registry().get("secure_storage_agent")
    assert isinstance(storage_agent, SecureStorageAgent)
    records = storage_agent.list_files(actor_uid=current_user.uid)
    return EncryptedFileListResponse(count=len(records), files=records)


@router.get(
    "/{file_id}/metadata",
    response_model=EncryptedFileMetadata,
    summary="Retrieve encrypted file metadata",
)
async def get_encrypted_file_metadata(
    file_id: str,
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> EncryptedFileMetadata:
    """Return non-secret metadata for a single encrypted file."""
    storage_agent = get_agent_registry().get("secure_storage_agent")
    assert isinstance(storage_agent, SecureStorageAgent)
    return storage_agent.get_file_metadata(file_id, actor_uid=current_user.uid)
