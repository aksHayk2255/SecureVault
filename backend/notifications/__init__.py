"""Security alert notification dispatcher package."""

from .dispatcher import (
    AlertSeverity,
    NotificationDispatcher,
    build_email_templates,
    get_notification_dispatcher,
    sanitize_notification_text,
)

__all__ = [
    "AlertSeverity",
    "NotificationDispatcher",
    "build_email_templates",
    "get_notification_dispatcher",
    "sanitize_notification_text",
]
