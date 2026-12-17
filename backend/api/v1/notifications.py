"""Notification center and alert telemetry endpoints for SecureVault-AI API v1."""

from fastapi import APIRouter, Depends, Query

from agents.alert_notification_agent import AlertNotificationAgent
from agents.registry import get_agent_registry
from authentication.firebase_auth import AuthenticatedUser, get_authorized_vault_user
from models.notification import (
    DeleteNotificationResponse,
    MarkAllReadResponse,
    NotificationListResponse,
    NotificationRecord,
    NotificationTelemetryResponse,
    UnreadCountResponse,
)

router = APIRouter(prefix="/notifications", tags=["Alerts & Notifications"])


def _get_alert_agent() -> AlertNotificationAgent:
    agent = get_agent_registry().get("alert_notification_agent")
    if not isinstance(agent, AlertNotificationAgent):  # pragma: no cover - defensive guard
        return AlertNotificationAgent()
    return agent


@router.get("", response_model=NotificationListResponse, summary="List user notifications")
async def list_notifications(
    unread_only: bool = Query(default=False),
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> NotificationListResponse:
    """Return per-user security notifications ordered newest first."""
    agent = _get_alert_agent()
    items = agent.list_notifications(user_id=current_user.uid, unread_only=unread_only)
    unread = agent.get_unread_count(user_id=current_user.uid)
    return NotificationListResponse(count=len(items), unread_count=unread, notifications=items)


@router.get("/unread-count", response_model=UnreadCountResponse, summary="Get unread notification count")
async def get_unread_count(
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> UnreadCountResponse:
    """Return unread notification count for the authenticated user."""
    unread = _get_alert_agent().get_unread_count(user_id=current_user.uid)
    return UnreadCountResponse(unread_count=unread)


@router.get("/telemetry", response_model=NotificationTelemetryResponse, summary="Get alert delivery telemetry")
async def get_notification_telemetry(
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> NotificationTelemetryResponse:
    """Return monitoring counters for Alert & Notification Agent."""
    return _get_alert_agent().get_telemetry(user_id=current_user.uid)


@router.patch("/{notification_id}/read", response_model=NotificationRecord, summary="Mark notification read")
async def mark_notification_read(
    notification_id: str,
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> NotificationRecord:
    """Mark a single notification owned by the caller as read."""
    return _get_alert_agent().mark_read(user_id=current_user.uid, notification_id=notification_id)


@router.post("/mark-all-read", response_model=MarkAllReadResponse, summary="Mark all notifications read")
async def mark_all_notifications_read(
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> MarkAllReadResponse:
    """Mark all unread notifications owned by the caller as read."""
    return _get_alert_agent().mark_all_read(user_id=current_user.uid)


@router.delete(
    "/{notification_id}",
    response_model=DeleteNotificationResponse,
    summary="Delete a notification",
)
async def delete_notification(
    notification_id: str,
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> DeleteNotificationResponse:
    """Delete a notification owned by the caller."""
    return _get_alert_agent().delete_notification(
        user_id=current_user.uid,
        notification_id=notification_id,
    )
