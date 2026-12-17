"""Tests for Phase 10 Alert and Notification Agent, SMTP templates, duplicate suppression, and ACLs."""

import base64
import secrets

import pytest
from fastapi.testclient import TestClient

from agents.alert_notification_agent import AlertNotificationAgent
from agents.registry import get_agent_registry
from app.config import get_settings
from app.main import app
from database.auth_store import get_auth_store
from database.encrypted_file_store import get_encrypted_file_store
from database.key_metadata_store import get_key_metadata_store
from database.notification_store import get_notification_store
from database.security_store import get_security_store
from models.auth import UserAuthProfile
from models.notification import DeliveryStatus, NotificationSeverity, NotificationType
from notifications import dispatcher as dispatcher_module

client = TestClient(app)


@pytest.fixture(autouse=True)
def isolated_notification_env(tmp_path, monkeypatch):
    test_master_b64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    settings = get_settings()
    monkeypatch.setattr(settings, "vault_master_key", test_master_b64)
    monkeypatch.setattr(settings, "local_vault_storage_dir", str(tmp_path / "vault_blobs"))
    monkeypatch.setattr(settings, "smtp_host", "")
    get_auth_store().clear_memory()
    get_key_metadata_store().clear_memory()
    get_encrypted_file_store().clear_memory()
    get_security_store().clear_memory()
    get_notification_store().clear_memory()
    yield
    get_auth_store().clear_memory()
    get_key_metadata_store().clear_memory()
    get_encrypted_file_store().clear_memory()
    get_security_store().clear_memory()
    get_notification_store().clear_memory()


def test_notification_creation_and_duplicate_prevention() -> None:
    agent = get_agent_registry().get("alert_notification_agent")
    assert isinstance(agent, AlertNotificationAgent)

    first = agent.notify(
        user_id="notif_user_1",
        event_type=NotificationType.SUSPICIOUS_LOGIN,
        severity=NotificationSeverity.MEDIUM,
        title="Suspicious Login Pattern",
        message="Unusual login activity detected.",
        source_event_key="dedup:login:1",
    )
    assert first is not None
    assert first.read is False
    assert first.delivery_status == DeliveryStatus.IN_APP_ONLY

    # Duplicate within suppression window is ignored
    duplicate = agent.notify(
        user_id="notif_user_1",
        event_type=NotificationType.SUSPICIOUS_LOGIN,
        severity=NotificationSeverity.MEDIUM,
        title="Suspicious Login Pattern",
        message="Unusual login activity detected.",
        source_event_key="dedup:login:1",
    )
    assert duplicate is None


def test_email_notification_delivery_and_failure_handling(monkeypatch) -> None:
    settings = get_settings()
    monkeypatch.setattr(settings, "smtp_host", "smtp.example.local")
    monkeypatch.setattr(settings, "smtp_port", 587)
    monkeypatch.setattr(settings, "smtp_use_tls", True)
    monkeypatch.setattr(settings, "smtp_username", "mailer")
    monkeypatch.setattr(settings, "smtp_password", "app-secret")

    sent_messages = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=10):
            self.host = host
            self.port = port

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def starttls(self):
            pass

        def login(self, user, pwd):
            pass

        def send_message(self, msg):
            sent_messages.append(msg)

    monkeypatch.setattr(dispatcher_module.smtplib, "SMTP", FakeSMTP)

    agent = get_agent_registry().get("alert_notification_agent")
    assert isinstance(agent, AlertNotificationAgent)
    record = agent.notify(
        user_id="smtp_user",
        event_type=NotificationType.CRITICAL_SECURITY_ALERT,
        severity=NotificationSeverity.CRITICAL,
        title="Critical Vault Alert",
        message="Multiple decryption failures detected.",
        recipient_email="security@example.local",
        source_event_key="smtp-test-1",
    )
    assert record is not None
    assert record.delivery_status == DeliveryStatus.SENT
    assert len(sent_messages) == 1
    raw_email = sent_messages[0].as_string()
    assert "text/plain" in raw_email
    assert "text/html" in raw_email
    assert "[URGENT][SecureVault-AI Critical Alert]" in sent_messages[0]["Subject"]

    # Simulate SMTP failure -> graceful FAILED status while keeping in-app record
    class BrokenSMTP(FakeSMTP):
        def send_message(self, msg):
            raise OSError("SMTP connection refused")

    monkeypatch.setattr(dispatcher_module.smtplib, "SMTP", BrokenSMTP)
    failed_record = agent.notify(
        user_id="smtp_user",
        event_type=NotificationType.FILE_QUARANTINED,
        severity=NotificationSeverity.HIGH,
        title="Quarantine Notice",
        message="File quarantined.",
        recipient_email="security@example.local",
        source_event_key="smtp-test-2",
    )
    assert failed_record is not None
    assert failed_record.delivery_status == DeliveryStatus.FAILED
    assert "refused" in (failed_record.delivery_error or "").lower()


def test_notification_ownership_read_mark_all_and_delete() -> None:
    agent = get_agent_registry().get("alert_notification_agent")
    assert isinstance(agent, AlertNotificationAgent)

    n1 = agent.notify(
        user_id="alice_notif",
        event_type=NotificationType.SUCCESSFUL_LOGIN,
        severity=NotificationSeverity.LOW,
        title="Login Success",
        message="Signed in.",
        source_event_key="n1",
    )
    n2 = agent.notify(
        user_id="alice_notif",
        event_type=NotificationType.FILE_RESTORED,
        severity=NotificationSeverity.LOW,
        title="File Restored",
        message="Restored file.",
        source_event_key="n2",
    )
    assert n1 is not None and n2 is not None

    # Unread count & listing for Alice
    assert client.get("/api/v1/notifications/unread-count", headers={"X-Vault-User": "alice_notif"}).json()["unread_count"] == 2
    list_res = client.get("/api/v1/notifications", headers={"X-Vault-User": "alice_notif"}).json()
    assert list_res["count"] == 2

    # Bob cannot read, mark read, or delete Alice's notifications
    assert client.get("/api/v1/notifications", headers={"X-Vault-User": "bob_notif"}).json()["count"] == 0
    assert client.patch(f"/api/v1/notifications/{n1.notification_id}/read", headers={"X-Vault-User": "bob_notif"}).status_code == 403
    assert client.delete(f"/api/v1/notifications/{n1.notification_id}", headers={"X-Vault-User": "bob_notif"}).status_code == 403

    # Alice marks n1 read -> unread_count becomes 1
    read_res = client.patch(f"/api/v1/notifications/{n1.notification_id}/read", headers={"X-Vault-User": "alice_notif"})
    assert read_res.status_code == 200
    assert read_res.json()["read"] is True
    assert client.get("/api/v1/notifications/unread-count", headers={"X-Vault-User": "alice_notif"}).json()["unread_count"] == 1

    # Mark all read -> unread_count becomes 0
    mark_all = client.post("/api/v1/notifications/mark-all-read", headers={"X-Vault-User": "alice_notif"})
    assert mark_all.status_code == 200
    assert mark_all.json()["updated_count"] == 1
    assert client.get("/api/v1/notifications/unread-count", headers={"X-Vault-User": "alice_notif"}).json()["unread_count"] == 0

    # Delete n1 -> listing count becomes 1
    del_res = client.delete(f"/api/v1/notifications/{n1.notification_id}", headers={"X-Vault-User": "alice_notif"})
    assert del_res.status_code == 200
    assert client.get("/api/v1/notifications", headers={"X-Vault-User": "alice_notif"}).json()["count"] == 1


def test_critical_anomaly_integration_and_sensitive_info_filtering() -> None:
    # Register user profile with email so critical anomaly attempts delivery
    get_auth_store().save_profile(UserAuthProfile(uid="anom_alert_user", email="alert_target@example.local"))

    # Trigger 3 unauthorized access events -> CRITICAL anomaly -> auto notification
    for _ in range(3):
        client.post(
            "/api/v1/security/analyze",
            json={
                "event_type": "unauthorized_access",
                "file_id": "secret_doc_7",
                "success": False,
                "detail": "password=SuperSecret123 otp_code=654321",
            },
            headers={"X-Vault-User": "anom_alert_user"},
        )

    notif_res = client.get("/api/v1/notifications", headers={"X-Vault-User": "anom_alert_user"}).json()
    assert notif_res["count"] >= 1
    critical_notifs = [n for n in notif_res["notifications"] if n["severity"] == "CRITICAL"]
    assert len(critical_notifs) == 1

    # Sensitive filtering test
    agent = get_agent_registry().get("alert_notification_agent")
    assert isinstance(agent, AlertNotificationAgent)
    filtered = agent.notify(
        user_id="filter_user",
        event_type=NotificationType.CRITICAL_SECURITY_ALERT,
        severity=NotificationSeverity.CRITICAL,
        title="Leak Check password=MyPassword123",
        message="Details otp_code=999888 -----BEGIN RSA PRIVATE KEY-----\nABC\n-----END RSA PRIVATE KEY-----",
        source_event_key="filter-test",
    )
    assert filtered is not None
    assert "MyPassword123" not in filtered.title
    assert "999888" not in filtered.message
    assert "BEGIN RSA PRIVATE KEY" not in filtered.message


def test_alert_notification_agent_registry_and_all_seven_active() -> None:
    registry = get_agent_registry()
    agent = registry.get("alert_notification_agent")
    assert isinstance(agent, AlertNotificationAgent)
    assert agent.describe().phase.value == "active"

    # All 7 agents are now active in the registry
    descriptors = registry.list_descriptors()
    assert len(descriptors) == 7
    assert all(d.phase.value == "active" for d in descriptors)

    # Preview contract stays intact
    preview_res = client.post("/api/v1/agents/alert_notification_agent/preview")
    assert preview_res.status_code == 200
    assert preview_res.json()["implemented"] is False

    exec_res = agent.execute({"action": "telemetry", "user_id": "telemetry_check"})
    assert exec_res.implemented is True
    assert exec_res.payload["notifications_generated"] == 0
