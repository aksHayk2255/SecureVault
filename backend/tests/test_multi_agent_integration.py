"""Phase 11 end-to-end multi-agent integration tests across all seven SecureVault-AI agents."""

import base64
import secrets
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from agents.orchestrator import get_agent_orchestrator
from agents.registry import get_agent_registry
from app.config import get_settings
from app.main import app
from authentication.firebase_auth import AuthenticatedUser
from database.auth_store import get_auth_store
from database.encrypted_file_store import get_encrypted_file_store
from database.key_metadata_store import get_key_metadata_store
from database.notification_store import get_notification_store
from database.security_store import get_security_store
from storage.vault_repository import get_vault_storage_repository

client = TestClient(app)


@pytest.fixture(autouse=True)
def isolated_integration_env(tmp_path, monkeypatch):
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


def test_complete_end_to_end_workflows_and_all_three_algorithms() -> None:
    # Step 1: Create authenticated session for Alice
    sess_res = client.post(
        "/api/v1/auth/sessions",
        json={"device_label": "Integration Workstation"},
        headers={"X-Vault-User": "int_alice"},
    )
    assert sess_res.status_code == 201
    alice_headers = {"X-Vault-Session": sess_res.json()["session_id"]}

    # Verify all 7 agents are active in registry
    agents_res = client.get("/api/v1/agents")
    assert agents_res.status_code == 200
    assert agents_res.json()["count"] == 7
    assert all(a["phase"] == "active" for a in agents_res.json()["agents"])

    # Encrypt 3 files covering AES-256-GCM, RSA-OAEP, and HYBRID AES-RSA
    aes_payload = b"%PDF-1.4\n1 0 obj\n<< /Title (Standard) >>\nendobj\n%%EOF"
    rsa_payload = b"tiny-api-secret-v1"
    hybrid_payload = b"Confidential salary & identity records"

    res_aes = client.post(
        "/api/v1/encryption/recommend",
        files={"file": ("standard.pdf", aes_payload, "application/pdf")},
        headers=alice_headers,
    )
    assert res_aes.status_code == 200
    assert res_aes.json()["recommendation"]["recommended_algorithm"] == "AES-256-GCM"

    enc_aes = client.post(
        "/api/v1/encryption/encrypt",
        files={"file": ("standard.pdf", aes_payload, "application/pdf")},
        headers=alice_headers,
    )
    enc_rsa = client.post(
        "/api/v1/encryption/encrypt",
        files={"file": ("token.txt", rsa_payload, "text/plain")},
        data={"small_payload_key_wrap_only": "true"},
        headers=alice_headers,
    )
    enc_hybrid = client.post(
        "/api/v1/encryption/encrypt",
        files={"file": ("confidential_salary.txt", hybrid_payload, "text/plain")},
        headers=alice_headers,
    )

    assert enc_aes.status_code == 201
    assert enc_rsa.status_code == 201
    assert enc_hybrid.status_code == 201

    assert enc_aes.json()["metadata"]["algorithm_used"] == "AES-256-GCM"
    assert enc_rsa.json()["metadata"]["algorithm_used"] == "RSA-OAEP"
    assert enc_hybrid.json()["metadata"]["algorithm_used"] == "HYBRID AES-RSA"

    # Verify sanitized multi-agent workflow trace
    trace = enc_hybrid.json()["workflow_trace"]
    assert trace["status"] == "completed"
    traced_agents = [s["agent_id"] for s in trace["steps"]]
    assert "access_authentication_agent" in traced_agents
    assert "file_analysis_agent" in traced_agents
    assert "encryption_recommendation_agent" in traced_agents
    assert "key_management_agent" in traced_agents
    assert "secure_storage_agent" in traced_agents
    assert "anomaly_detection_agent" in traced_agents
    assert "alert_notification_agent" in traced_agents

    # Decrypt all 3 files back to exact original bytes
    for enc_res, expected_bytes in (
        (enc_aes, aes_payload),
        (enc_rsa, rsa_payload),
        (enc_hybrid, hybrid_payload),
    ):
        file_id = enc_res.json()["metadata"]["file_id"]
        dec_res = client.post("/api/v1/encryption/decrypt", json={"file_id": file_id}, headers=alice_headers)
        assert dec_res.status_code == 200
        assert dec_res.content == expected_bytes
        assert "X-Trace-Id" in dec_res.headers

    # Dashboard reflects live counts, algorithm distribution, activity, and notifications
    dash = client.get("/api/v1/vault/dashboard", headers=alice_headers)
    assert dash.status_code == 200
    d = dash.json()
    assert d["total_encrypted_files"] == 3
    assert d["active_files"] == 3
    assert d["quarantined_files"] == 0
    assert len(d["algorithm_distribution"]) == 3
    assert d["unread_notifications"] >= 1  # login notification
    assert len(d["recent_files"]) == 3
    assert len(d["recent_activities"]) >= 6


def test_key_rotation_compatibility_with_previously_encrypted_files() -> None:
    alice_sess = client.post(
        "/api/v1/auth/sessions",
        json={"device_label": "Key Rotation Client"},
        headers={"X-Vault-User": "rot_alice"},
    ).json()["session_id"]
    headers = {"X-Vault-Session": alice_sess}

    original_bytes = b"Long-lived financial archive encrypted under v1"
    enc_res = client.post(
        "/api/v1/encryption/encrypt",
        files={"file": ("financial_archive.txt", original_bytes, "text/plain")},
        headers=headers,
    )
    assert enc_res.status_code == 201
    file_id = enc_res.json()["metadata"]["file_id"]
    key_id_v1 = enc_res.json()["metadata"]["key_id"]

    # Rotate key v1 -> v2
    rot_res = client.post("/api/v1/keys/rotate", json={"key_id": key_id_v1}, headers=headers)
    assert rot_res.status_code == 200
    assert rot_res.json()["rotated_key"]["key_version"] == 2

    # File encrypted under key v1 must still decrypt cleanly after rotation
    dec_res = client.post("/api/v1/encryption/decrypt", json={"file_id": file_id}, headers=headers)
    assert dec_res.status_code == 200
    assert dec_res.content == original_bytes


def test_cross_user_isolation_and_expired_authentication() -> None:
    alice_sess = client.post(
        "/api/v1/auth/sessions",
        json={"device_label": "Alice"},
        headers={"X-Vault-User": "iso_int_alice"},
    ).json()["session_id"]
    bob_sess = client.post(
        "/api/v1/auth/sessions",
        json={"device_label": "Bob"},
        headers={"X-Vault-User": "iso_int_bob"},
    ).json()["session_id"]

    enc_res = client.post(
        "/api/v1/encryption/encrypt",
        files={"file": ("alice_vault.txt", b"alice only", "text/plain")},
        headers={"X-Vault-Session": alice_sess},
    )
    assert enc_res.status_code == 201
    file_id = enc_res.json()["metadata"]["file_id"]

    # Bob's dashboard and decryption cannot see or access Alice's file
    bob_dash = client.get("/api/v1/vault/dashboard", headers={"X-Vault-Session": bob_sess}).json()
    assert bob_dash["total_encrypted_files"] == 0
    assert client.post("/api/v1/encryption/decrypt", json={"file_id": file_id}, headers={"X-Vault-Session": bob_sess}).status_code == 403

    # Expire Alice's session -> operations rejected with 401
    sess_obj = get_auth_store().get_session(alice_sess)
    assert sess_obj is not None
    get_auth_store().save_session(
        sess_obj.model_copy(update={"expires_at": datetime.now(timezone.utc) - timedelta(minutes=2)})
    )
    assert client.post("/api/v1/encryption/decrypt", json={"file_id": file_id}, headers={"X-Vault-Session": alice_sess}).status_code == 401
    assert client.get("/api/v1/vault/dashboard", headers={"X-Vault-Session": alice_sess}).status_code == 401


def test_critical_quarantine_notification_restore_and_integrity() -> None:
    alice_sess = client.post(
        "/api/v1/auth/sessions",
        json={"device_label": "Quarantine Test"},
        headers={"X-Vault-User": "quar_alice"},
    ).json()["session_id"]
    headers = {"X-Vault-Session": alice_sess}

    secret_bytes = b"Critical corporate IP"
    enc_res = client.post(
        "/api/v1/encryption/encrypt",
        files={"file": ("confidential_ip.txt", secret_bytes, "text/plain")},
        headers=headers,
    )
    file_id = enc_res.json()["metadata"]["file_id"]

    # 4 failed decryptions trigger CRITICAL anomaly -> automatic quarantine + notification
    for _ in range(4):
        client.post(
            "/api/v1/security/analyze",
            json={"event_type": "file_decrypt", "file_id": file_id, "success": False, "detail": "Bad tag"},
            headers=headers,
        )

    assert client.post("/api/v1/encryption/decrypt", json={"file_id": file_id}, headers=headers).status_code == 403

    notifs = client.get("/api/v1/notifications", headers=headers).json()["notifications"]
    assert any(n["severity"] == "CRITICAL" and n["associated_file"] == file_id for n in notifs)

    # Restore -> decrypt succeeds again
    assert client.post(f"/api/v1/storage/{file_id}/restore", json={}, headers=headers).status_code == 200
    dec_ok = client.post("/api/v1/encryption/decrypt", json={"file_id": file_id}, headers=headers)
    assert dec_ok.status_code == 200
    assert dec_ok.content == secret_bytes

    # Tampered storage blob rejected without returning partial plaintext
    meta = enc_res.json()["metadata"]
    blob_path = get_vault_storage_repository().base_dir / meta["encrypted_filename"]
    blob = blob_path.read_bytes()
    blob_path.write_bytes(bytes([blob[0] ^ 0xFF]) + blob[1:])
    tamper_res = client.post("/api/v1/encryption/decrypt", json={"file_id": file_id}, headers=headers)
    assert tamper_res.status_code == 400
    assert secret_bytes not in tamper_res.content


def test_agent_failure_handling_rollback_and_nonblocking_notifications(monkeypatch) -> None:
    orchestrator = get_agent_orchestrator()
    user = AuthenticatedUser(uid="fail_test_user")

    # 1. Storage metadata failure must roll back blob and leave zero misleading file records
    def broken_save(_metadata):
        raise RuntimeError("Simulated Firestore write failure")

    with monkeypatch.context() as mp:
        mp.setattr(get_encrypted_file_store(), "save", broken_save)
        with pytest.raises(RuntimeError):
            orchestrator.orchestrate_file_encryption(
                user=user,
                filename="atomic_test.txt",
                content=b"atomic content",
                declared_mime_type="text/plain",
            )
    assert len(get_encrypted_file_store().list_all()) == 0
    assert list(get_vault_storage_repository().base_dir.glob("*.svenc")) == []

    # 2. Telemetry / notification failure must NOT interrupt completed encryption
    anomaly_agent = get_agent_registry().get("anomaly_detection_agent")
    monkeypatch.setattr(anomaly_agent, "record_and_evaluate", lambda **_kwargs: (_ for _ in ()).throw(RuntimeError("Telemetry down")))

    ok_res = orchestrator.orchestrate_file_encryption(
        user=user,
        filename="resilient_doc.txt",
        content=b"still encrypted safely",
        declared_mime_type="text/plain",
    )
    assert ok_res.encryption_performed is True
    assert ok_res.workflow_trace is not None
    degraded_steps = [s for s in ok_res.workflow_trace.steps if s.execution_status == "degraded"]
    assert len(degraded_steps) == 1
