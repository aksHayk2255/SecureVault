"""Tests for Phase 9 Anomaly Detection Agent, rules, 0–100 risk scoring, automated response, and isolation."""

import base64
import secrets

import pytest
from fastapi.testclient import TestClient

from agents.anomaly_detection_agent import AnomalyDetectionAgent, classify_risk_severity
from agents.registry import get_agent_registry
from app.config import get_settings
from app.main import app
from database.auth_store import get_auth_store
from database.encrypted_file_store import get_encrypted_file_store
from database.key_metadata_store import get_key_metadata_store
from database.security_store import get_security_store
from models.security import ActivityEventType, RiskSeverity
from storage.vault_repository import get_vault_storage_repository

client = TestClient(app)


@pytest.fixture(autouse=True)
def isolated_security_environment(tmp_path, monkeypatch):
    test_master_b64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    settings = get_settings()
    monkeypatch.setattr(settings, "vault_master_key", test_master_b64)
    monkeypatch.setattr(settings, "local_vault_storage_dir", str(tmp_path / "vault_blobs"))
    get_auth_store().clear_memory()
    get_key_metadata_store().clear_memory()
    get_encrypted_file_store().clear_memory()
    get_security_store().clear_memory()
    yield
    get_auth_store().clear_memory()
    get_key_metadata_store().clear_memory()
    get_encrypted_file_store().clear_memory()
    get_security_store().clear_memory()


def test_risk_score_severity_classification() -> None:
    assert classify_risk_severity(0) == RiskSeverity.LOW
    assert classify_risk_severity(29) == RiskSeverity.LOW
    assert classify_risk_severity(30) == RiskSeverity.MEDIUM
    assert classify_risk_severity(59) == RiskSeverity.MEDIUM
    assert classify_risk_severity(60) == RiskSeverity.HIGH
    assert classify_risk_severity(79) == RiskSeverity.HIGH
    assert classify_risk_severity(80) == RiskSeverity.CRITICAL
    assert classify_risk_severity(100) == RiskSeverity.CRITICAL


def test_failed_login_detection_and_fresh_auth_requirement() -> None:
    agent = get_agent_registry().get("anomaly_detection_agent")
    assert isinstance(agent, AnomalyDetectionAgent)

    # Create a session for user_brute so fresh_auth is initially valid
    sess_res = client.post(
        "/api/v1/auth/sessions",
        json={"device_label": "Chrome"},
        headers={"X-Vault-User": "user_brute"},
    )
    assert sess_res.status_code == 201

    # 6 failed login attempts within 5 minutes -> HIGH severity + fresh auth required
    for idx in range(6):
        agent.record_activity(
            user_id="user_brute",
            event_type=ActivityEventType.LOGIN_ATTEMPT,
            success=False,
            ip_address="203.0.113.5",
            detail=f"Failed attempt {idx + 1}",
        )

    detected = agent.analyze_user_activity(user_id="user_brute")
    assert len(detected) == 1
    assert detected[0].anomaly_type == "failed_login_burst"
    assert detected[0].severity == RiskSeverity.HIGH
    assert detected[0].fresh_auth_required is True

    # Account is NOT permanently locked out — user can still create a new fresh session
    new_sess = client.post(
        "/api/v1/auth/sessions",
        json={"device_label": "Recovery Login"},
        headers={"X-Vault-User": "user_brute"},
    )
    assert new_sess.status_code == 201


def test_excessive_file_access_detection() -> None:
    agent = get_agent_registry().get("anomaly_detection_agent")
    assert isinstance(agent, AnomalyDetectionAgent)

    for _ in range(22):
        agent.record_activity(
            user_id="user_burst",
            event_type=ActivityEventType.FILE_ACCESS,
            success=True,
            file_id="file_target_001",
            ip_address="192.0.2.20",
        )

    detected = agent.analyze_user_activity(user_id="user_burst")
    assert any(a.anomaly_type == "excessive_file_access" for a in detected)


def test_ip_change_rule_ignores_single_change_and_flags_multiple() -> None:
    agent = get_agent_registry().get("anomaly_detection_agent")
    assert isinstance(agent, AnomalyDetectionAgent)

    # Single IP change (2 distinct IPs) must NOT trigger an IP anomaly
    agent.record_activity(user_id="user_roam", event_type=ActivityEventType.LOGIN_ATTEMPT, ip_address="198.51.100.1")
    agent.record_activity(user_id="user_roam", event_type=ActivityEventType.FILE_ACCESS, ip_address="198.51.100.2")
    assert agent.analyze_user_activity(user_id="user_roam") == []

    # Third distinct IP within 10 minutes triggers MEDIUM rapid_ip_changes
    agent.record_activity(user_id="user_roam", event_type=ActivityEventType.FILE_ACCESS, ip_address="203.0.113.9")
    detected = agent.analyze_user_activity(user_id="user_roam")
    assert len(detected) == 1
    assert detected[0].anomaly_type == "rapid_ip_changes"
    assert detected[0].severity == RiskSeverity.MEDIUM


def test_repeated_unauthorized_access_triggers_critical_anomaly() -> None:
    agent = get_agent_registry().get("anomaly_detection_agent")
    assert isinstance(agent, AnomalyDetectionAgent)

    for _ in range(3):
        agent.record_activity(
            user_id="user_unauth",
            event_type=ActivityEventType.UNAUTHORIZED_ACCESS,
            success=False,
            file_id="file_protected_99",
            ip_address="198.51.100.88",
            detail="Attempted access to restricted file",
        )

    detected = agent.analyze_user_activity(user_id="user_unauth")
    assert len(detected) == 1
    assert detected[0].anomaly_type == "repeated_unauthorized_access"
    assert detected[0].severity == RiskSeverity.CRITICAL
    assert detected[0].risk_score >= 80


def test_failed_decryption_triggers_critical_response_and_quarantine() -> None:
    # Encrypt a real file owned by user_dec_victim
    enc_res = client.post(
        "/api/v1/encryption/encrypt",
        files={"file": ("critical_target.txt", b"vital encrypted payload", "text/plain")},
        headers={"X-Vault-User": "user_dec_victim"},
    )
    assert enc_res.status_code == 201
    meta = enc_res.json()["metadata"]
    file_id = meta["file_id"]

    # Simulate 4 failed decryption attempts via /api/v1/security/analyze
    for _ in range(4):
        res = client.post(
            "/api/v1/security/analyze",
            json={
                "event_type": "file_decrypt",
                "file_id": file_id,
                "success": False,
                "ip_address": "198.51.100.55",
                "detail": "Tag verification failed",
            },
            headers={"X-Vault-User": "user_dec_victim"},
        )
        assert res.status_code == 200

    # File must now be automatically quarantined (CRITICAL response), blob preserved, never deleted
    file_meta = client.get(
        f"/api/v1/encryption/{file_id}/metadata",
        headers={"X-Vault-User": "user_dec_victim"},
    ).json()
    assert file_meta["storage_status"] == "quarantined"
    blob = get_vault_storage_repository().read_encrypted_blob(meta["encrypted_filename"])
    assert len(blob) == meta["encrypted_size"]

    # Authorized user can restore the file cleanly
    restore_res = client.post(
        f"/api/v1/storage/{file_id}/restore",
        json={"authorization_note": "Cleared after review"},
        headers={"X-Vault-User": "user_dec_victim"},
    )
    assert restore_res.status_code == 200
    assert restore_res.json()["storage_status"] == "active"


def test_user_level_isolation_on_security_endpoints() -> None:
    client.post(
        "/api/v1/security/analyze",
        json={"event_type": "login_attempt", "success": True, "detail": "Alice login"},
        headers={"X-Vault-User": "iso_alice"},
    )
    for _ in range(6):
        client.post(
            "/api/v1/security/analyze",
            json={"event_type": "login_attempt", "success": False, "detail": "Bob failed login"},
            headers={"X-Vault-User": "iso_bob"},
        )

    alice_act = client.get("/api/v1/security/activity", headers={"X-Vault-User": "iso_alice"}).json()
    alice_anom = client.get("/api/v1/security/anomalies", headers={"X-Vault-User": "iso_alice"}).json()
    alice_risk = client.get("/api/v1/security/risk-summary", headers={"X-Vault-User": "iso_alice"}).json()

    bob_risk = client.get("/api/v1/security/risk-summary", headers={"X-Vault-User": "iso_bob"}).json()

    assert alice_act["count"] == 1
    assert alice_anom["count"] == 0
    assert alice_risk["current_risk_level"] == "LOW"

    assert bob_risk["total_anomalies"] >= 1
    assert bob_risk["current_risk_level"] in {"HIGH", "CRITICAL"}


def test_anomaly_detection_agent_registry_integration() -> None:
    registry = get_agent_registry()
    agent = registry.get("anomaly_detection_agent")
    assert isinstance(agent, AnomalyDetectionAgent)

    descriptor = agent.describe()
    assert descriptor.phase.value == "active"
    assert descriptor.status == "active"

    # Preview contract stays intact
    preview_res = client.post("/api/v1/agents/anomaly_detection_agent/preview")
    assert preview_res.status_code == 200
    assert preview_res.json()["implemented"] is False

    exec_res = agent.execute({"action": "analyze", "user_id": "registry_user"})
    assert exec_res.implemented is True
    assert "risk_summary" in exec_res.payload
