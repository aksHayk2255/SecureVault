"""Alert and notification dispatch service with SMTP HTML/text templates and secret filtering."""

import html
import logging
import re
import smtplib
from email.message import EmailMessage
from enum import Enum
from typing import Dict, Optional, Tuple

from app.config import get_settings
from models.notification import DeliveryStatus, NotificationRecord, NotificationSeverity

logger = logging.getLogger("securevault.notifications")

_SENSITIVE_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----", re.IGNORECASE),
    re.compile(r"(password|passwd|otp_code|otp|totp_secret|aes_key|private_key)\s*[:=]\s*\S+", re.IGNORECASE),
)

_SEVERITY_SUBJECT_PREFIX = {
    NotificationSeverity.LOW: "[SecureVault-AI Info]",
    NotificationSeverity.MEDIUM: "[SecureVault-AI Warning]",
    NotificationSeverity.HIGH: "[SecureVault-AI Alert]",
    NotificationSeverity.CRITICAL: "[URGENT][SecureVault-AI Critical Alert]",
}

_SEVERITY_BADGE_COLOR = {
    NotificationSeverity.LOW: "#06b6d4",
    NotificationSeverity.MEDIUM: "#f59e0b",
    NotificationSeverity.HIGH: "#f97316",
    NotificationSeverity.CRITICAL: "#ef4444",
}


class AlertSeverity(str, Enum):
    """Legacy foundation severity enum retained for compatibility."""

    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


def sanitize_notification_text(text: str) -> str:
    """Redact any accidental sensitive credentials, OTPs, or private key blocks."""
    cleaned = text or ""
    for pattern in _SENSITIVE_PATTERNS:
        cleaned = pattern.sub("[REDACTED_SENSITIVE_VALUE]", cleaned)
    return cleaned


def build_email_templates(record: NotificationRecord) -> Tuple[str, str, str]:
    """Generate `(subject, plain_text_body, html_body)` for a security notification."""
    prefix = _SEVERITY_SUBJECT_PREFIX.get(record.severity, "[SecureVault-AI]")
    safe_title = sanitize_notification_text(record.title)
    safe_message = sanitize_notification_text(record.message)
    subject = f"{prefix} {safe_title}"

    ts_str = record.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
    file_line = f"Affected File: {record.associated_file}\n" if record.associated_file else ""

    plain_body = (
        f"SecureVault-AI Security Notification\n"
        f"Severity: {record.severity.value}\n"
        f"Event: {record.event_type.value}\n"
        f"Time: {ts_str}\n"
        f"{file_line}\n"
        f"{safe_message}\n\n"
        f"Review your Security Activity timeline in SecureVault-AI for full details.\n"
    )

    badge_color = _SEVERITY_BADGE_COLOR.get(record.severity, "#06b6d4")
    file_html = (
        f"<p style='margin:6px 0;color:#94a3b8;font-size:12px;'>"
        f"Affected File: <code>{html.escape(record.associated_file)}</code></p>"
        if record.associated_file
        else ""
    )

    html_body = f"""<!doctype html>
<html>
  <body style="background:#060b16;color:#e2e8f0;font-family:Arial,sans-serif;padding:24px;">
    <div style="max-width:560px;margin:0 auto;background:#0f172a;border:1px solid #1e293b;border-radius:12px;padding:24px;">
      <span style="display:inline-block;padding:4px 10px;border-radius:999px;background:{badge_color};color:#020617;font-size:11px;font-weight:bold;">
        {html.escape(record.severity.value)}
      </span>
      <h2 style="margin:14px 0 8px;color:#f8fafc;font-size:18px;">{html.escape(safe_title)}</h2>
      <p style="margin:0 0 12px;color:#cbd5e1;font-size:14px;line-height:1.5;">{html.escape(safe_message)}</p>
      <p style="margin:6px 0;color:#94a3b8;font-size:12px;">Event Type: <code>{html.escape(record.event_type.value)}</code></p>
      <p style="margin:6px 0;color:#94a3b8;font-size:12px;">Timestamp: {html.escape(ts_str)}</p>
      {file_html}
    </div>
  </body>
</html>"""

    return subject, plain_body, html_body


class NotificationDispatcher:
    """Dispatches security events over SMTP (HTML + plain text) with safe fallback."""

    def dispatch_foundation_event(self, event_type: str, severity: AlertSeverity, summary: str) -> Dict[str, str]:
        """Log sanitized structured event metadata."""
        safe_summary = sanitize_notification_text(summary)
        logger.info("Security alert logged [%s] (%s): %s", severity.value, event_type, safe_summary)
        return {
            "status": "logged",
            "event_type": event_type,
            "severity": severity.value,
        }

    def send_email_notification(
        self,
        *,
        recipient_email: str,
        subject: str,
        plain_body: str,
        html_body: str,
    ) -> Tuple[DeliveryStatus, Optional[str]]:
        """Send an email notification using configurable SMTP settings."""
        settings = get_settings()
        if not settings.smtp_host.strip():
            return DeliveryStatus.IN_APP_ONLY, None

        msg = EmailMessage()
        msg["From"] = settings.smtp_sender_email
        msg["To"] = recipient_email
        msg["Subject"] = subject
        msg.set_content(plain_body)
        msg.add_alternative(html_body, subtype="html")

        try:
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as client:
                if settings.smtp_use_tls:
                    client.starttls()
                if settings.smtp_username and settings.smtp_password:
                    client.login(settings.smtp_username, settings.smtp_password)
                client.send_message(msg)
            return DeliveryStatus.SENT, None
        except Exception as exc:
            logger.warning("SMTP delivery failed for %s: %s", recipient_email, exc)
            return DeliveryStatus.FAILED, str(exc)


_dispatcher: Optional[NotificationDispatcher] = None


def get_notification_dispatcher() -> NotificationDispatcher:
    """Return singleton NotificationDispatcher."""
    global _dispatcher
    if _dispatcher is None:
        _dispatcher = NotificationDispatcher()
    return _dispatcher
