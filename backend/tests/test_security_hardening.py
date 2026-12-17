"""Phase 12 security hardening, production config validation, persistence, and rate-limit tests."""

import base64
import logging
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

import pyotp
import pytest
from fastapi.testclient import TestClient

from agents.access_authentication_agent import AccessAuthenticationAgent
from agents.key_management_agent import KeyManagementAgent
from agents.registry import get_agent_registry
from app.config import Settings, get_settings, validate_startup_configuration
from app.exceptions import ConfigurationError, DatabaseUnavailableError, KeyManagementError
from app.main import app, create_app
from authentication import firebase_auth as auth_module
from database.auth_store import AuthStore, get_auth_store
from database.encrypted_file_store import EncryptedFileStore, get_encrypted_file_store
from database.firestore_client import FirestoreManager
from database.key_metadata_store import KeyMetadataStore, get_key_metadata_store
from database.notification_store import NotificationStore, get_notification_store
from database.security_store import SecurityStore, get_security_store
from models.encryption_recommendation import RecommendedAlgorithm
from models.notification import NotificationSeverity, NotificationType
from models.security import ActivityEventType
from storage.vault_repository import get_vault_storage_repository
from utils.rate_limiter import get_rate_limiter

client = TestClient(app)


@pytest.fixture(autouse=True)
def isolated_hardening_env(tmp_path, monkeypatch):
    test_master_b64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    settings = get_settings()
    monkeypatch.setattr(settings, "environment", "test")
    monkeypatch.setattr(settings, "debug", True)
    monkeypatch.setattr(settings, "vault_master_key", test_master_b64)
    monkeypatch.setattr(settings, "vault_previous_master_keys", [])
    monkeypatch.setattr(settings, "trusted_proxy_ips", [])
    monkeypatch.setattr(settings, "local_vault_storage_dir", str(tmp_path / "vault_blobs"))
    monkeypatch.setattr(settings, "smtp_host", "")
    monkeypatch.setattr(settings, "email_delivery_enabled", False)
    get_rate_limiter().clear()
    get_auth_store().clear_memory()
    get_key_metadata_store().clear_memory()
    get_encrypted_file_store().clear_memory()
    get_security_store().clear_memory()
    get_notification_store().clear_memory()
    yield test_master_b64
    get_rate_limiter().clear()
    get_auth_store().clear_memory()
    get_key_metadata_store().clear_memory()
    get_encrypted_file_store().clear_memory()
    get_security_store().clear_memory()
    get_notification_store().clear_memory()


# ---------------------------------------------------------------------------
# 1. Production Configuration Validation
# ---------------------------------------------------------------------------


def test_production_startup_refused_when_required_config_missing(tmp_path) -> None:
    cred_file = tmp_path / "firebase-admin.json"
    cred_file.write_text('{"type": "service_account"}', encoding="utf-8")
    valid_master = base64.b64encode(secrets.token_bytes(32)).decode("ascii")

    # Missing master key, Firebase creds, debug=True, wildcard CORS
    bad_prod = Settings(
        environment="production",
        debug=True,
        cors_origins=["*"],
        vault_master_key="",
        firebase_credentials_path="",
        firebase_project_id="",
    )
    with pytest.raises(ConfigurationError) as exc_info:
        validate_startup_configuration(bad_prod, verify_firestore_connection=False)
    errors_text = " ".join(exc_info.value.details["errors"])
    assert "VAULT_MASTER_KEY" in errors_text
    assert "FIREBASE_CREDENTIALS_PATH" in errors_text
    assert "FIREBASE_PROJECT_ID" in errors_text
    assert "DEBUG must be false" in errors_text
    assert "CORS_ORIGINS" in errors_text

    # Enabled SMTP with missing host & invalid placeholder sender
    bad_smtp_prod = Settings(
        environment="production",
        debug=False,
        cors_origins=["https://vault.example.com"],
        vault_master_key=valid_master,
        firebase_credentials_path=str(cred_file),
        firebase_project_id="securevault-prod",
        email_delivery_enabled=True,
        smtp_host="",
        smtp_sender_email="noreply@securevault.local",
        smtp_username="mailer",
        smtp_password="",
        smtp_use_tls=False,
    )
    with pytest.raises(ConfigurationError) as smtp_exc:
        validate_startup_configuration(bad_smtp_prod, verify_firestore_connection=False)
    smtp_errors = " ".join(smtp_exc.value.details["errors"])
    assert "SMTP_HOST" in smtp_errors
    assert "SMTP_SENDER_EMAIL" in smtp_errors
    assert "SMTP_PASSWORD" in smtp_errors
    assert "SMTP_USE_TLS" in smtp_errors

    # App lifespan refuses startup cleanly in production without Firebase connectivity
    prod_settings = Settings(
        environment="production",
        debug=False,
        cors_origins=["https://vault.example.com"],
        vault_master_key=valid_master,
        firebase_credentials_path="",
        firebase_project_id="",
    )
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr("app.main.get_settings", lambda: prod_settings)
        mp.setattr("app.config.get_settings", lambda: prod_settings)
        prod_app = create_app()
        with pytest.raises(ConfigurationError):
            with TestClient(prod_app):
                pass


def test_production_validation_passes_with_complete_config(tmp_path, monkeypatch) -> None:
    cred_file = tmp_path / "firebase-admin.json"
    cred_file.write_text('{"type": "service_account"}', encoding="utf-8")
    valid_master = base64.b64encode(secrets.token_bytes(32)).decode("ascii")

    monkeypatch.setattr(FirestoreManager, "initialize", lambda self: (True, "connected"))

    ok_prod = Settings(
        environment="production",
        debug=False,
        cors_origins=["https://vault.example.com"],
        vault_master_key=valid_master,
        firebase_credentials_path=str(cred_file),
        firebase_project_id="securevault-prod",
        email_delivery_enabled=True,
        smtp_host="smtp.example.com",
        smtp_port=587,
        smtp_username="vault-mailer",
        smtp_password="strong-smtp-password",
        smtp_sender_email="security@vault.example.com",
        smtp_use_tls=True,
    )
    validate_startup_configuration(ok_prod, verify_firestore_connection=True)


# ---------------------------------------------------------------------------
# 2. Production Auth Fallback Disabled, Revoked/Expired JWT, Cross-User ACL
# ---------------------------------------------------------------------------


def test_dev_auth_fallback_disabled_in_production(monkeypatch) -> None:
    settings = get_settings()
    monkeypatch.setattr(settings, "environment", "production")

    # Even with X-Vault-User header or an existing session header, production requires Bearer JWT
    sess_res = client.post(
        "/api/v1/auth/sessions",
        json={"device_label": "Blocked"},
        headers={"X-Vault-User": "attacker"},
    )
    assert sess_res.status_code == 401

    dash_res = client.get("/api/v1/vault/dashboard", headers={"X-Vault-User": "local_vault_operator"})
    assert dash_res.status_code == 401

    upload_res = client.post(
        "/api/v1/vault/files",
        files={"file": ("doc.txt", b"hello", "text/plain")},
        data={"confirm_encryption": "true"},
        headers={"X-Vault-User": "local_vault_operator"},
    )
    assert upload_res.status_code == 401


def test_revoked_and_expired_firebase_tokens_rejected_in_production(monkeypatch) -> None:
    settings = get_settings()
    monkeypatch.setattr(settings, "environment", "production")
    manager = auth_module.get_firestore_manager()
    fake_db = _FakeFirestoreClient()
    monkeypatch.setattr(type(manager), "is_configured", property(lambda _self: True))
    monkeypatch.setattr(manager, "initialize", lambda: (True, "mocked"))
    monkeypatch.setattr(manager, "get_client", lambda: fake_db)

    def fake_verify(token: str, check_revoked: bool = True):
        assert check_revoked is True
        if token == "revoked_jwt":
            raise ValueError("Firebase ID token has been revoked.")
        if token == "expired_jwt":
            raise ValueError("Firebase ID token has expired.")
        return {"uid": "prod_alice", "email": "alice@example.com", "email_verified": True}

    monkeypatch.setattr(auth_module.firebase_auth, "verify_id_token", fake_verify)

    rev_res = client.get("/api/v1/vault/dashboard", headers={"Authorization": "Bearer revoked_jwt"})
    assert rev_res.status_code == 401
    assert "revoked" in rev_res.json()["error"]["message"].lower()

    exp_res = client.get("/api/v1/vault/dashboard", headers={"Authorization": "Bearer expired_jwt"})
    assert exp_res.status_code == 401
    assert "expired" in exp_res.json()["error"]["message"].lower()

    ok_res = client.get("/api/v1/vault/dashboard", headers={"Authorization": "Bearer valid_jwt"})
    assert ok_res.status_code == 200


def test_cross_user_isolation_keys_sessions_notifications() -> None:
    s_alice = client.post("/api/v1/auth/sessions", json={"device_label": "A"}, headers={"X-Vault-User": "alice"}).json()["session_id"]
    s_bob = client.post("/api/v1/auth/sessions", json={"device_label": "B"}, headers={"X-Vault-User": "bob"}).json()["session_id"]

    # Bob cannot inspect or rotate Alice's key
    key_alice = client.post(
        "/api/v1/keys/generate",
        json={"file_id": "alice_only_doc", "algorithm": "AES-256-GCM"},
        headers={"X-Vault-Session": s_alice},
    ).json()
    assert client.get(f"/api/v1/keys/{key_alice['key_id']}/metadata", headers={"X-Vault-Session": s_bob}).status_code == 403
    assert client.post("/api/v1/keys/rotate", json={"key_id": key_alice["key_id"]}, headers={"X-Vault-Session": s_bob}).status_code == 403

    # Bob cannot revoke Alice's session
    assert client.delete(f"/api/v1/auth/sessions/{s_alice}", headers={"X-Vault-Session": s_bob}).status_code in {403, 404}

    # Bob cannot read/delete Alice's notifications
    notifs = client.get("/api/v1/notifications", headers={"X-Vault-Session": s_alice}).json()["notifications"]
    assert len(notifs) >= 1
    alice_notif_id = notifs[0]["notification_id"]
    assert client.patch(f"/api/v1/notifications/{alice_notif_id}/read", headers={"X-Vault-Session": s_bob}).status_code == 403
    assert client.delete(f"/api/v1/notifications/{alice_notif_id}", headers={"X-Vault-Session": s_bob}).status_code == 403


# ---------------------------------------------------------------------------
# 3. Master Key Validation, Weak Placeholder Rejection & Master Rotation
# ---------------------------------------------------------------------------


def test_weak_or_missing_master_key_rejected() -> None:
    settings = get_settings()
    settings.vault_master_key = ""
    missing_res = client.post("/api/v1/keys/generate", json={"file_id": "missing_mk", "algorithm": "AES-256-GCM"})
    assert missing_res.status_code == 400
    assert missing_res.json()["error"]["code"] == "KEY_MANAGEMENT_ERROR"

    settings.vault_master_key = "changeme"
    res = client.post("/api/v1/keys/generate", json={"file_id": "weak_mk", "algorithm": "AES-256-GCM"})
    assert res.status_code == 400
    assert res.json()["error"]["code"] == "KEY_MANAGEMENT_ERROR"


def test_master_key_rotation_preserves_file_and_totp_access(isolated_hardening_env, monkeypatch) -> None:
    old_master = isolated_hardening_env
    new_master = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    headers = {"X-Vault-User": "mk_user"}

    # Encrypt Hybrid file + enroll TOTP under old master key
    payload = b"Confidential master rotation archive"
    enc_res = client.post(
        "/api/v1/vault/files",
        files={"file": ("confidential_mk.txt", payload, "text/plain")},
        data={"confirm_encryption": "true"},
        headers=headers,
    )
    assert enc_res.status_code == 201
    file_id = enc_res.json()["metadata"]["file_id"]

    setup_res = client.post("/api/v1/auth/totp/setup", json={"account_label": "mk@example.com"}, headers=headers)
    assert setup_res.status_code == 200
    secret = [q for q in setup_res.json()["provisioning_uri"].split("secret=")[1].split("&")][0]

    # Switch active VAULT_MASTER_KEY and configure VAULT_PREVIOUS_MASTER_KEYS
    settings = get_settings()
    monkeypatch.setattr(settings, "vault_master_key", new_master)
    monkeypatch.setattr(settings, "vault_previous_master_keys", [old_master])

    # File encrypted under old master key remains decryptable via fallback
    dec_res = client.post("/api/v1/encryption/decrypt", json={"file_id": file_id}, headers=headers)
    assert dec_res.status_code == 200
    assert dec_res.content == payload

    # Re-wrap stored keys & TOTP secret cleanly to the new master key, then retire old master key
    key_agent = get_agent_registry().get("key_management_agent")
    auth_agent = get_agent_registry().get("access_authentication_agent")
    assert isinstance(key_agent, KeyManagementAgent)
    assert isinstance(auth_agent, AccessAuthenticationAgent)
    assert key_agent.rewrap_keys_for_master_rotation(old_master_key=old_master, new_master_key=new_master) >= 1
    assert auth_agent.rewrap_totp_secret_for_master_rotation(uid="mk_user", old_master_key=old_master, new_master_key=new_master) is True

    monkeypatch.setattr(settings, "vault_previous_master_keys", [])
    assert client.post("/api/v1/encryption/decrypt", json={"file_id": file_id}, headers=headers).content == payload
    totp_res = client.post("/api/v1/auth/totp/verify", json={"code": pyotp.TOTP(secret).now()}, headers=headers)
    assert totp_res.status_code == 200


# ---------------------------------------------------------------------------
# 4. Vault Upload Endpoint, Corrupted Ciphertext & Rollback
# ---------------------------------------------------------------------------


def test_vault_upload_endpoint_and_failure_rollback(monkeypatch) -> None:
    headers = {"X-Vault-User": "vault_user"}
    secret_bytes = b"Vault file requiring confirmation"

    # Unconfirmed upload refused cleanly
    unconf = client.post(
        "/api/v1/vault/files",
        files={"file": ("personal_notes.txt", secret_bytes, "text/plain")},
        data={"confirm_encryption": "false"},
        headers=headers,
    )
    assert unconf.status_code == 400
    assert len(get_encrypted_file_store().list_all()) == 0

    # Confirmed upload executes analysis + recommendation + keygen + encryption + storage
    conf = client.post(
        "/api/v1/vault/files",
        files={"file": ("personal_notes.txt", secret_bytes, "text/plain")},
        data={"confirm_encryption": "true"},
        headers=headers,
    )
    assert conf.status_code == 201
    meta = conf.json()["metadata"]
    assert meta["algorithm_used"] == "HYBRID AES-RSA"
    assert meta["owner_uid"] == "vault_user"

    # Tamper stored ciphertext -> 400 with zero plaintext leaked
    blob_path = get_vault_storage_repository().base_dir / meta["encrypted_filename"]
    raw_blob = blob_path.read_bytes()
    blob_path.write_bytes(bytes([raw_blob[0] ^ 0xFF]) + raw_blob[1:])
    bad_dec = client.post("/api/v1/encryption/decrypt", json={"file_id": meta["file_id"]}, headers=headers)
    assert bad_dec.status_code == 400
    assert secret_bytes not in bad_dec.content

    # Simulated DB failure rolls back blob AND key metadata
    before_keys = len(get_key_metadata_store().list_all())
    with monkeypatch.context() as mp:
        mp.setattr(get_encrypted_file_store(), "save", lambda _m: (_ for _ in ()).throw(DatabaseUnavailableError("DB write error")))
        fail_res = client.post(
            "/api/v1/vault/files",
            files={"file": ("rollback.txt", b"rollback me", "text/plain")},
            data={"confirm_encryption": "true"},
            headers=headers,
        )
        assert fail_res.status_code == 503
    assert len(get_key_metadata_store().list_all()) == before_keys


# ---------------------------------------------------------------------------
# 5. Stateful Firestore Persistence Across Restarts & No Silent Memory Fallback
# ---------------------------------------------------------------------------


class _FakeDocSnapshot:
    def __init__(self, data: Dict[str, Any] | None) -> None:
        self._data = data

    @property
    def exists(self) -> bool:
        return self._data is not None

    def to_dict(self) -> Dict[str, Any]:
        return dict(self._data or {})


class _FakeDocRef:
    def __init__(self, bucket: Dict[str, Dict[str, Any]], doc_id: str) -> None:
        self._bucket = bucket
        self._doc_id = doc_id

    def set(self, payload: Dict[str, Any]) -> None:
        self._bucket[self._doc_id] = dict(payload)

    def get(self) -> _FakeDocSnapshot:
        return _FakeDocSnapshot(self._bucket.get(self._doc_id))

    def delete(self) -> None:
        self._bucket.pop(self._doc_id, None)


class _FakeCollection:
    def __init__(self, bucket: Dict[str, Dict[str, Any]], filters: List[tuple] | None = None) -> None:
        self._bucket = bucket
        self._filters = filters or []

    def document(self, doc_id: str) -> _FakeDocRef:
        return _FakeDocRef(self._bucket, doc_id)

    def where(self, field: str, op: str, value: Any) -> "_FakeCollection":
        return _FakeCollection(self._bucket, [*self._filters, (field, op, value)])

    def stream(self) -> List[_FakeDocSnapshot]:
        out: List[_FakeDocSnapshot] = []
        for data in self._bucket.values():
            if all(op == "==" and data.get(field) == value for field, op, value in self._filters):
                out.append(_FakeDocSnapshot(data))
        return out


class _FakeFirestoreClient:
    def __init__(self) -> None:
        self._collections: Dict[str, Dict[str, Dict[str, Any]]] = {}

    def collection(self, name: str) -> _FakeCollection:
        return _FakeCollection(self._collections.setdefault(name, {}))


def test_firestore_persistence_survives_store_recreation_and_rejects_db_outage(monkeypatch) -> None:
    fake_db = _FakeFirestoreClient()
    manager = FirestoreManager(settings=Settings(environment="test", firebase_credentials_path="fake.json"))
    monkeypatch.setattr(type(manager), "is_configured", property(lambda _s: True))
    monkeypatch.setattr(manager, "get_client", lambda: fake_db)

    # Write via initial store instances
    key_store_1 = KeyMetadataStore(firestore_manager=manager)
    file_store_1 = EncryptedFileStore(firestore_manager=manager)
    sec_store_1 = SecurityStore(firestore_manager=manager)
    notif_store_1 = NotificationStore(firestore_manager=manager)

    key_agent_1 = KeyManagementAgent(store=key_store_1)
    key_meta = key_agent_1.generate_keys(
        file_id="fs_doc_1",
        owner_uid="fs_alice",
        recommendation=None,
        algorithm=RecommendedAlgorithm.AES_256_GCM,
    )
    ts = datetime.now(timezone.utc)
    sec_store_1.set_last_analysis_timestamp("fs_alice", ts)

    from models.notification import DeliveryStatus, NotificationRecord

    notif_store_1.save(
        NotificationRecord(
            notification_id="notif_fs_1",
            user_id="fs_alice",
            event_type=NotificationType.SUCCESSFUL_LOGIN,
            severity=NotificationSeverity.LOW,
            title="Persisted Alert",
            message="Stored in Firestore",
            delivery_status=DeliveryStatus.IN_APP_ONLY,
        )
    )

    # Simulate backend restart by creating brand-new store instances sharing only fake_db
    key_store_2 = KeyMetadataStore(firestore_manager=manager)
    sec_store_2 = SecurityStore(firestore_manager=manager)
    notif_store_2 = NotificationStore(firestore_manager=manager)

    assert key_store_2.get(key_meta.key_id) is not None
    assert sec_store_2.get_last_analysis_timestamp("fs_alice") == ts
    assert len(notif_store_2.list_for_user("fs_alice")) == 1
    assert len(notif_store_2.list_for_user("fs_bob")) == 0  # isolated in Firestore query

    # Outage must raise DatabaseUnavailableError rather than falling back silently to memory
    monkeypatch.setattr(manager, "get_client", lambda: None)
    with pytest.raises(DatabaseUnavailableError):
        file_store_1.list_all()
    with pytest.raises(DatabaseUnavailableError):
        AuthStore(firestore_manager=manager).get_profile("fs_alice")


# ---------------------------------------------------------------------------
# 6. Rate Limiting, Untrusted Client IP Spoofing Prevention & Zero Secret Leaks
# ---------------------------------------------------------------------------


def test_rate_limiting_and_ip_spoofing_protection(monkeypatch) -> None:
    settings = get_settings()
    monkeypatch.setattr(settings, "rate_limit_auth_per_minute", 2)
    monkeypatch.setattr(settings, "rate_limit_file_crypto_per_minute", 2)
    monkeypatch.setattr(settings, "rate_limit_key_ops_per_minute", 2)

    headers = {"X-Vault-User": "rate_alice"}

    # Auth session creation rate limit
    assert client.post("/api/v1/auth/sessions", json={}, headers=headers).status_code == 201
    assert client.post("/api/v1/auth/sessions", json={}, headers=headers).status_code == 201
    limited_sess = client.post("/api/v1/auth/sessions", json={}, headers=headers)
    assert limited_sess.status_code == 429
    assert limited_sess.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"

    # Key generation rate limit
    assert client.post("/api/v1/keys/generate", json={"file_id": "rl_1", "algorithm": "AES-256-GCM"}, headers=headers).status_code == 201
    assert client.post("/api/v1/keys/generate", json={"file_id": "rl_2", "algorithm": "AES-256-GCM"}, headers=headers).status_code == 201
    assert client.post("/api/v1/keys/generate", json={"file_id": "rl_3", "algorithm": "AES-256-GCM"}, headers=headers).status_code == 429

    # File encryption rate limit
    for _ in range(2):
        assert client.post("/api/v1/encryption/encrypt", files={"file": ("a.txt", b"data", "text/plain")}, headers=headers).status_code == 201
    assert client.post("/api/v1/encryption/encrypt", files={"file": ("a.txt", b"data", "text/plain")}, headers=headers).status_code == 429

    # Spoofed ip_address in body or X-Forwarded-For must be ignored by security monitoring
    spoof_res = client.post(
        "/api/v1/security/analyze",
        json={"event_type": "login_attempt", "success": True, "ip_address": "1.2.3.4", "detail": "Check IP"},
        headers={**headers, "X-Forwarded-For": "5.6.7.8"},
    )
    assert spoof_res.status_code == 200
    events = client.get("/api/v1/security/activity", headers=headers).json()["events"]
    assert events[0]["ip_address"] not in {"1.2.3.4", "5.6.7.8"}


def test_no_sensitive_secrets_leaked_in_logs_or_api_responses(caplog, isolated_hardening_env) -> None:
    caplog.set_level(logging.DEBUG)
    headers = {"X-Vault-User": "leak_check_user"}
    secret_content = b"SUPER_SECRET_PLAINTEXT_DO_NOT_LOG"

    enc_res = client.post(
        "/api/v1/vault/files",
        files={"file": ("private_key_backup.txt", secret_content, "text/plain")},
        data={"confirm_encryption": "true"},
        headers=headers,
    )
    assert enc_res.status_code == 201
    setup_res = client.post("/api/v1/auth/totp/setup", json={"account_label": "leak@example.com"}, headers=headers)
    assert setup_res.status_code == 200

    # API response must never expose master key, protected RSA key, AES key, or plaintext
    assert isolated_hardening_env not in enc_res.text
    assert "BEGIN RSA PRIVATE KEY" not in enc_res.text
    assert "SUPER_SECRET_PLAINTEXT_DO_NOT_LOG" not in enc_res.text

    # Logs must never record master key, plaintext bytes, or TOTP secrets
    totp_secret = setup_res.json()["provisioning_uri"].split("secret=")[1].split("&")[0]
    combined_logs = "\n".join(rec.getMessage() for rec in caplog.records)
    assert isolated_hardening_env not in combined_logs
    assert "SUPER_SECRET_PLAINTEXT_DO_NOT_LOG" not in combined_logs
    assert totp_secret not in combined_logs
