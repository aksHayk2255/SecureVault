"""Secure Storage Agent endpoints for SecureVault-AI API v1."""

from fastapi import APIRouter, Depends, Request

from agents.alert_notification_agent import AlertNotificationAgent
from agents.anomaly_detection_agent import AnomalyDetectionAgent
from agents.registry import get_agent_registry
from agents.secure_storage_agent import SecureStorageAgent
from app.exceptions import AuthorizationError
from authentication.firebase_auth import AuthenticatedUser, get_authorized_vault_user
from utils.validators import resolve_client_ip
from models.encrypted_file import EncryptedFileMetadata
from models.notification import NotificationSeverity, NotificationType
from models.security import ActivityEventType
from models.storage import (
    DeleteStorageFileResponse,
    QuarantineRequest,
    RestoreRequest,
    StorageFileListResponse,
    StorageOverviewResponse,
)

router = APIRouter(prefix="/storage", tags=["Secure Storage"])


def _get_storage_agent() -> SecureStorageAgent:
    agent = get_agent_registry().get("secure_storage_agent")
    if not isinstance(agent, SecureStorageAgent):  # pragma: no cover - defensive guard
        return SecureStorageAgent()
    return agent


@router.get("/files", response_model=StorageFileListResponse, summary="List managed encrypted files")
async def list_storage_files(
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> StorageFileListResponse:
    """List encrypted files authorized for the authenticated user."""
    files = _get_storage_agent().list_files(actor_uid=current_user.uid)
    return StorageFileListResponse(count=len(files), files=files)


@router.get("/overview", response_model=StorageOverviewResponse, summary="Get storage and quarantine overview")
async def get_storage_overview(
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> StorageOverviewResponse:
    """Return aggregate storage utilization and quarantine status counts."""
    return _get_storage_agent().get_storage_overview(actor_uid=current_user.uid)


@router.post(
    "/{file_id}/quarantine",
    response_model=EncryptedFileMetadata,
    summary="Quarantine an encrypted file",
)
async def quarantine_storage_file(
    request: Request,
    file_id: str,
    payload: QuarantineRequest,
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> EncryptedFileMetadata:
    """Quarantine an encrypted file without deleting its ciphertext blob."""
    anomaly_agent = get_agent_registry().get("anomaly_detection_agent")
    client_ip = resolve_client_ip(request)
    try:
        res = _get_storage_agent().quarantine_file(
            file_id=file_id,
            reason=payload.reason,
            actor_uid=current_user.uid,
        )
        if isinstance(anomaly_agent, AnomalyDetectionAgent):
            anomaly_agent.record_activity(
                user_id=current_user.uid,
                event_type=ActivityEventType.QUARANTINE,
                success=True,
                ip_address=client_ip,
                file_id=file_id,
                session_id=current_user.session_id,
                detail=f"Quarantined file: {payload.reason}",
            )
        alert_agent = get_agent_registry().get("alert_notification_agent")
        if isinstance(alert_agent, AlertNotificationAgent):
            alert_agent.notify(
                user_id=current_user.uid,
                event_type=NotificationType.FILE_QUARANTINED,
                severity=NotificationSeverity.HIGH,
                title="Encrypted File Quarantined",
                message=f"File '{res.original_filename}' was quarantined: {payload.reason}",
                recipient_email=current_user.email,
                source_event_key=f"quarantine:{file_id}",
                associated_file=file_id,
            )
        return res
    except AuthorizationError as exc:
        if isinstance(anomaly_agent, AnomalyDetectionAgent):
            anomaly_agent.record_and_evaluate(
                user_id=current_user.uid,
                event_type=ActivityEventType.UNAUTHORIZED_ACCESS,
                success=False,
                ip_address=client_ip,
                file_id=file_id,
                session_id=current_user.session_id,
                detail=exc.message,
            )
        raise


@router.post(
    "/{file_id}/restore",
    response_model=EncryptedFileMetadata,
    summary="Restore a quarantined encrypted file",
)
async def restore_storage_file(
    request: Request,
    file_id: str,
    payload: RestoreRequest = RestoreRequest(),
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> EncryptedFileMetadata:
    """Restore a quarantined encrypted file after authorization and SHA-256 integrity verification."""
    res = _get_storage_agent().restore_file(
        file_id=file_id,
        actor_uid=current_user.uid,
        authorization_note=payload.authorization_note,
    )
    anomaly_agent = get_agent_registry().get("anomaly_detection_agent")
    if isinstance(anomaly_agent, AnomalyDetectionAgent):
        anomaly_agent.record_activity(
            user_id=current_user.uid,
            event_type=ActivityEventType.RESTORE,
            success=True,
            ip_address=resolve_client_ip(request),
            file_id=file_id,
            session_id=current_user.session_id,
            detail="Restored quarantined file",
        )
    alert_agent = get_agent_registry().get("alert_notification_agent")
    if isinstance(alert_agent, AlertNotificationAgent):
        alert_agent.notify(
            user_id=current_user.uid,
            event_type=NotificationType.FILE_RESTORED,
            severity=NotificationSeverity.LOW,
            title="Quarantined File Restored",
            message=f"File '{res.original_filename}' passed SHA-256 verification and was restored to active storage.",
            recipient_email=current_user.email,
            source_event_key=f"restore:{file_id}",
            associated_file=file_id,
        )
    return res


@router.delete(
    "/{file_id}",
    response_model=DeleteStorageFileResponse,
    summary="Delete an encrypted file",
)
async def delete_storage_file(
    file_id: str,
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> DeleteStorageFileResponse:
    """Permanently delete an encrypted file blob and its metadata record."""
    return _get_storage_agent().delete_file(file_id=file_id, actor_uid=current_user.uid)
