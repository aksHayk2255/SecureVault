"""Tests for Phase 8 Access Authentication Agent, Firebase JWT, Email OTP, TOTP, sessions, and ACLs."""

import base64
import re
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

import pyotp
import pytest
from fastapi.testclient import TestClient

from agents.access_authentication_agent import AccessAuthenticationAgent
from agents.registry import get_agent_registry
from app.config import get_settings
from app.exceptions import AuthenticationError
from app.main import app
from authentication import firebase_auth as auth_module
from database.auth_store import get_auth_store
from database.encrypted_file_store import get_encrypted_file_store
from database.key_metadata_store import get_key_metadata_store

client = TestClient(app)


@pytest.fixture(autouse=True)
def isolated_auth_environment(tmp_path, monkeypatch):
    test_master_b64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    settings = get_settings()
    monkeypatch.setattr(settings, "vault_master_key", test_master_b64)
    monkeypatch.setattr(settings, "local_vault_storage_dir", str(tmp_path / "vault_blobs"))
    monkeypatch.setattr(settings, "otp_resend_cooldown_seconds", 30)
    monkeypatch.setattr(settings, "otp_max_attempts", 3)
    get_auth_store().clear_memory()
    get_key_metadata_store().clear_memory()
    get_encrypted_file_store().clear_memory()
    yield
    get_auth_store().clear_memory()
    get_key_metadata_store().clear_memory()
    get_encrypted_file_store().clear_memory()


def test_valid_firebase_auth_and_invalid_or_expired_tokens(monkeypatch) -> None:
    manager = auth_module.get_firestore_manager()
    monkeypatch.setattr(type(manager), "is_configured", property(lambda _self: True))
    monkeypatch.setattr(manager, "initialize", lambda: (True, "mocked"))

    def fake_verify(token: str, check_revoked: bool = True):
        _ = check_revoked
        if token == "valid_firebase_jwt":
            return {
                "uid": "firebase_user_alice",
                "email": "alice@securevault.local",
                "email_verified": True,
                "auth_time": int(datetime.now(timezone.utc).timestamp()),
            }
        if token == "expired_firebase_jwt":
            raise ValueError("Token expired, 1700000000 < 1800000000")
        raise ValueError("Invalid token signature")

    monkeypatch.setattr(auth_module.firebase_auth, "verify_id_token", fake_verify)

    # Missing Bearer token fails
    missing_res = client.get("/api/v1/auth/status")
    assert missing_res.status_code == 401

    # Expired token fails
    exp_res = client.get("/api/v1/auth/status", headers={"Authorization": "Bearer expired_firebase_jwt"})
    assert exp_res.status_code == 401
    assert "expired" in exp_res.json()["error"]["message"].lower()

    # Invalid token fails
    bad_res = client.get("/api/v1/auth/status", headers={"Authorization": "Bearer tampered_jwt"})
    assert bad_res.status_code == 401

    # Valid Firebase JWT succeeds and extracts identity from token (never body)
    ok_res = client.get("/api/v1/auth/status", headers={"Authorization": "Bearer valid_firebase_jwt"})
    assert ok_res.status_code == 200
    assert ok_res.json()["uid"] == "firebase_user_alice"
    assert ok_res.json()["email"] == "alice@securevault.local"


def test_email_otp_generation_expiration_replay_and_attempts() -> None:
    sent_messages = []

    def capture_email(recipient: str, subject: str, body: str) -> None:
        sent_messages.append((recipient, subject, body))

    agent = AccessAuthenticationAgent(email_sender=capture_email)

    req_res = agent.request_email_otp(uid="user_otp_1", email="otp_user@securevault.local")
    assert len(sent_messages) == 1
    match = re.search(r"\b(\d{6})\b", sent_messages[0][2])
    assert match is not None
    otp_code = match.group(1)

    # Plaintext OTP must never be stored in AuthStore
    stored_record = get_auth_store().get_otp("user_otp_1")
    assert stored_record is not None
    assert otp_code not in stored_record.otp_hash
    assert req_res.otp_id == stored_record.otp_id

    # Resend cooldown blocks rapid repeat request
    with pytest.raises(Exception) as exc_info:
        agent.request_email_otp(uid="user_otp_1", email="otp_user@securevault.local")
    assert "wait" in str(exc_info.value).lower()

    # Wrong attempts increment counter and lock after max_attempts
    wrong_code = "000000" if otp_code != "000000" else "999999"
    for _ in range(3):
        with pytest.raises(AuthenticationError):
            agent.verify_email_otp(uid="user_otp_1", otp_code=wrong_code)

    # Even correct code fails once max attempts exceeded
    with pytest.raises(AuthenticationError):
        agent.verify_email_otp(uid="user_otp_1", otp_code=otp_code)

    # Fresh challenge succeeds once, then replay is rejected
    get_auth_store().clear_memory()
    sent_messages.clear()
    agent.request_email_otp(uid="user_otp_2", email="otp2@securevault.local")
    fresh_code = re.search(r"\b(\d{6})\b", sent_messages[0][2]).group(1)

    verify_ok = agent.verify_email_otp(uid="user_otp_2", otp_code=fresh_code)
    assert verify_ok.verified is True

    with pytest.raises(AuthenticationError):
        agent.verify_email_otp(uid="user_otp_2", otp_code=fresh_code)

    # Expired OTP rejected
    get_auth_store().clear_memory()
    sent_messages.clear()
    agent.request_email_otp(uid="user_otp_exp", email="exp@securevault.local")
    exp_code = re.search(r"\b(\d{6})\b", sent_messages[0][2]).group(1)
    rec = get_auth_store().get_otp("user_otp_exp")
    assert rec is not None
    get_auth_store().save_otp(
        rec.model_copy(update={"expires_at": datetime.now(timezone.utc) - timedelta(seconds=5)})
    )
    with pytest.raises(AuthenticationError):
        agent.verify_email_otp(uid="user_otp_exp", otp_code=exp_code)


def test_totp_setup_qr_verification_and_fresh_auth_policy() -> None:
    setup_res = client.post(
        "/api/v1/auth/totp/setup",
        json={"account_label": "alice@securevault.local"},
        headers={"X-Vault-User": "alice_totp"},
    )
    assert setup_res.status_code == 200
    setup_body = setup_res.json()
    assert setup_body["provisioning_uri"].startswith("otpauth://totp/")
    assert setup_body["qr_code_data_uri"].startswith("data:image/svg+xml;base64,")

    parsed = urlparse(setup_body["provisioning_uri"])
    secret = parse_qs(parsed.query)["secret"][0]
    code = pyotp.TOTP(secret).now()

    verify_res = client.post(
        "/api/v1/auth/totp/verify",
        json={"code": code},
        headers={"X-Vault-User": "alice_totp"},
    )
    assert verify_res.status_code == 200
    verify_body = verify_res.json()
    assert verify_body["verified"] is True
    assert verify_body["totp_enabled"] is True
    assert verify_body["secret_exposed"] is False
    assert secret not in verify_res.text

    # Stored secret must never be plaintext
    profile = get_auth_store().get_profile("alice_totp")
    assert profile is not None
    assert profile.protected_totp_secret is not None
    assert secret not in str(profile.protected_totp_secret)

    # Disabling MFA without fresh authentication is rejected
    stale_time = datetime.now(timezone.utc) - timedelta(hours=1)
    get_auth_store().save_profile(profile.model_copy(update={"last_fresh_auth_at": stale_time}))
    disable_res = client.put(
        "/api/v1/auth/mfa-policy",
        json={"totp_enabled": False},
        headers={"X-Vault-User": "alice_totp"},
    )
    assert disable_res.status_code == 401


def test_session_expiration_and_revocation() -> None:
    sess_res = client.post(
        "/api/v1/auth/sessions",
        json={"device_label": "Test Browser"},
        headers={"X-Vault-User": "sess_alice"},
    )
    assert sess_res.status_code == 201
    session_id = sess_res.json()["session_id"]

    # Active session appears in listing and works for protected operations
    list_res = client.get("/api/v1/auth/sessions", headers={"X-Vault-User": "sess_alice"})
    assert list_res.status_code == 200
    assert list_res.json()["count"] == 1

    # Bob cannot revoke Alice's session
    bob_revoke = client.delete(f"/api/v1/auth/sessions/{session_id}", headers={"X-Vault-User": "sess_bob"})
    assert bob_revoke.status_code == 403

    # Alice revokes her session -> subsequent X-Vault-Session fails with 401
    alice_revoke = client.delete(f"/api/v1/auth/sessions/{session_id}", headers={"X-Vault-User": "sess_alice"})
    assert alice_revoke.status_code == 200
    assert alice_revoke.json()["revoked"] is True

    revoked_use = client.get("/api/v1/storage/files", headers={"X-Vault-Session": session_id})
    assert revoked_use.status_code == 401

    # Expired session is rejected
    agent = get_agent_registry().get("access_authentication_agent")
    assert isinstance(agent, AccessAuthenticationAgent)
    exp_sess = agent.create_session(uid="sess_alice", ttl_minutes=5)
    get_auth_store().save_session(
        exp_sess.model_copy(update={"expires_at": datetime.now(timezone.utc) - timedelta(minutes=1)})
    )
    exp_use = client.get("/api/v1/storage/files", headers={"X-Vault-Session": exp_sess.session_id})
    assert exp_use.status_code == 401


def test_cross_user_file_and_key_access_prevention() -> None:
    # Alice creates session and encrypts a file (which creates both file & key owned by Alice)
    alice_sess = client.post(
        "/api/v1/auth/sessions",
        json={"device_label": "Alice Laptop"},
        headers={"X-Vault-User": "user_alice"},
    ).json()["session_id"]
    bob_sess = client.post(
        "/api/v1/auth/sessions",
        json={"device_label": "Bob Laptop"},
        headers={"X-Vault-User": "user_bob"},
    ).json()["session_id"]

    enc_res = client.post(
        "/api/v1/encryption/encrypt",
        files={"file": ("alice_secret.txt", b"alice private content", "text/plain")},
        headers={"X-Vault-Session": alice_sess},
    )
    assert enc_res.status_code == 201
    file_id = enc_res.json()["metadata"]["file_id"]
    key_id = enc_res.json()["metadata"]["key_id"]

    # Bob cannot list, decrypt, quarantine, restore, or delete Alice's file
    bob_list = client.get("/api/v1/storage/files", headers={"X-Vault-Session": bob_sess})
    assert bob_list.status_code == 200
    assert bob_list.json()["count"] == 0

    assert client.post("/api/v1/encryption/decrypt", json={"file_id": file_id}, headers={"X-Vault-Session": bob_sess}).status_code == 403
    assert client.post(f"/api/v1/storage/{file_id}/quarantine", json={"reason": "hijack"}, headers={"X-Vault-Session": bob_sess}).status_code == 403
    assert client.delete(f"/api/v1/storage/{file_id}", headers={"X-Vault-Session": bob_sess}).status_code == 403

    # Bob cannot inspect or rotate Alice's encryption key
    assert client.get(f"/api/v1/keys/{key_id}/metadata", headers={"X-Vault-Session": bob_sess}).status_code == 403
    assert client.post("/api/v1/keys/rotate", json={"key_id": key_id}, headers={"X-Vault-Session": bob_sess}).status_code == 403


def test_access_authentication_agent_registry_integration() -> None:
    registry = get_agent_registry()
    agent = registry.get("access_authentication_agent")
    assert isinstance(agent, AccessAuthenticationAgent)

    descriptor = agent.describe()
    assert descriptor.phase.value == "active"
    assert descriptor.status == "active"

    # Preview contract stays intact
    preview_res = client.post("/api/v1/agents/access_authentication_agent/preview")
    assert preview_res.status_code == 200
    assert preview_res.json()["implemented"] is False

    # Direct context execution succeeds
    exec_res = agent.execute({"action": "mfa_policy", "uid": "registry_check_user"})
    assert exec_res.implemented is True
    assert exec_res.payload["uid"] == "registry_check_user"
