"""Tests for Phase 7 Secure Storage Agent, quarantine/restore lifecycle, authorization, and integrity checks."""

import base64
import secrets

import pytest
from fastapi.testclient import TestClient

from agents.registry import get_agent_registry
from agents.secure_storage_agent import SecureStorageAgent
from app.config import get_settings
from app.exceptions import FileValidationError
from app.main import app
from database.encrypted_file_store import get_encrypted_file_store
from database.key_metadata_store import get_key_metadata_store
from storage.vault_repository import get_vault_storage_repository

client = TestClient(app)


@pytest.fixture(autouse=True)
def isolated_storage_env(tmp_path, monkeypatch) -> str:
    test_master_b64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    settings = get_settings()
    monkeypatch.setattr(settings, "vault_master_key", test_master_b64)
    monkeypatch.setattr(settings, "local_vault_storage_dir", str(tmp_path / "vault_blobs"))
    get_key_metadata_store().clear_memory()
    get_encrypted_file_store().clear_memory()
    yield test_master_b64
    get_key_metadata_store().clear_memory()
    get_encrypted_file_store().clear_memory()


def _encrypt_sample_file(filename: str = "storage_sample.txt", content: bytes = b"Secure storage payload", owner: str | None = None) -> dict:
    headers = {"X-Vault-User": owner} if owner else {}
    res = client.post(
        "/api/v1/encryption/encrypt",
        files={"file": (filename, content, "text/plain")},
        headers=headers,
    )
    assert res.status_code == 201
    return res.json()["metadata"]


def test_encrypted_file_storage_listing_overview_and_access_tracking() -> None:
    meta = _encrypt_sample_file()
    assert meta["storage_status"] == "active"
    assert meta["storage_size"] == meta["encrypted_size"]
    assert meta["access_count"] == 0
    assert meta["last_accessed"] is None

    list_res = client.get("/api/v1/storage/files")
    assert list_res.status_code == 200
    assert list_res.json()["count"] == 1

    overview_res = client.get("/api/v1/storage/overview")
    assert overview_res.status_code == 200
    overview = overview_res.json()
    assert overview["total_files"] == 1
    assert overview["active_files"] == 1
    assert overview["quarantined_files"] == 0
    assert overview["total_encrypted_storage_bytes"] == meta["storage_size"]

    # Decrypting updates access_count and last_accessed
    dec_res = client.post("/api/v1/encryption/decrypt", json={"file_id": meta["file_id"]})
    assert dec_res.status_code == 200

    refreshed_meta = client.get(f"/api/v1/encryption/{meta['file_id']}/metadata").json()
    assert refreshed_meta["access_count"] == 1
    assert refreshed_meta["last_accessed"] is not None


def test_quarantine_blocks_decryption_and_restore_reenables_it() -> None:
    meta = _encrypt_sample_file("sensitive_audit.txt", b"audit evidence")
    file_id = meta["file_id"]

    # Quarantine file
    q_res = client.post(
        f"/api/v1/storage/{file_id}/quarantine",
        json={"reason": "Suspicious off-hours access anomaly"},
    )
    assert q_res.status_code == 200
    q_meta = q_res.json()
    assert q_meta["storage_status"] == "quarantined"
    assert q_meta["quarantine_reason"] == "Suspicious off-hours access anomaly"
    assert q_meta["quarantine_timestamp"] is not None

    # Encrypted blob must still exist on disk (never auto-deleted)
    blob = get_vault_storage_repository().read_encrypted_blob(meta["encrypted_filename"])
    assert len(blob) == meta["encrypted_size"]

    # Overview counts reflect quarantine
    ov = client.get("/api/v1/storage/overview").json()
    assert ov["total_files"] == 1
    assert ov["active_files"] == 0
    assert ov["quarantined_files"] == 1

    # Quarantined file cannot be decrypted
    blocked_dec = client.post("/api/v1/encryption/decrypt", json={"file_id": file_id})
    assert blocked_dec.status_code == 403
    assert blocked_dec.json()["error"]["code"] == "ACCESS_DENIED"

    # Authorized restore re-enables decryption
    r_res = client.post(
        f"/api/v1/storage/{file_id}/restore",
        json={"authorization_note": "Verified by security analyst"},
    )
    assert r_res.status_code == 200
    assert r_res.json()["storage_status"] == "active"
    assert r_res.json()["quarantine_reason"] is None

    ok_dec = client.post("/api/v1/encryption/decrypt", json={"file_id": file_id})
    assert ok_dec.status_code == 200
    assert ok_dec.content == b"audit evidence"


def test_deleted_file_cannot_be_retrieved_or_decrypted() -> None:
    meta = _encrypt_sample_file("ephemeral.txt", b"temporary data")
    file_id = meta["file_id"]

    del_res = client.delete(f"/api/v1/storage/{file_id}")
    assert del_res.status_code == 200
    assert del_res.json()["deleted"] is True

    # Deleted file retrieval, metadata, and deletion all fail with 404
    assert client.post("/api/v1/encryption/decrypt", json={"file_id": file_id}).status_code == 404
    assert client.get(f"/api/v1/encryption/{file_id}/metadata").status_code == 404
    assert client.delete(f"/api/v1/storage/{file_id}").status_code == 404

    ov = client.get("/api/v1/storage/overview").json()
    assert ov["total_files"] == 0
    assert ov["total_encrypted_storage_bytes"] == 0


def test_restore_rejects_tampered_quarantined_blob() -> None:
    meta = _encrypt_sample_file("tamper_restore.txt", b"original content")
    file_id = meta["file_id"]

    assert client.post(f"/api/v1/storage/{file_id}/quarantine", json={"reason": "Integrity check"}).status_code == 200

    storage = get_vault_storage_repository()
    blob_path = storage.base_dir / meta["encrypted_filename"]
    blob_bytes = blob_path.read_bytes()
    blob_path.write_bytes(bytes([blob_bytes[0] ^ 0xFF]) + blob_bytes[1:])

    restore_res = client.post(f"/api/v1/storage/{file_id}/restore", json={})
    assert restore_res.status_code == 400
    assert restore_res.json()["error"]["code"] == "DECRYPTION_ERROR"


def test_storage_traversal_prevention_and_authorization_enforcement() -> None:
    storage = get_vault_storage_repository()
    with pytest.raises(FileValidationError):
        storage.save_encrypted_blob("../escape_vault.svenc", b"ciphertext")

    # Owner isolation check
    meta = _encrypt_sample_file("owned_doc.txt", b"owner secret", owner="alice_uid")
    file_id = meta["file_id"]

    intruder_quarantine = client.post(
        f"/api/v1/storage/{file_id}/quarantine",
        json={"reason": "Unauthorized attempt"},
        headers={"X-Vault-User": "bob_uid"},
    )
    assert intruder_quarantine.status_code == 403
    assert intruder_quarantine.json()["error"]["code"] == "ACCESS_DENIED"

    intruder_delete = client.delete(
        f"/api/v1/storage/{file_id}",
        headers={"X-Vault-User": "bob_uid"},
    )
    assert intruder_delete.status_code == 403

    bad_bearer = client.get(
        "/api/v1/storage/files",
        headers={"Authorization": "Bearer invalid_jwt_token"},
    )
    assert bad_bearer.status_code == 401
    assert bad_bearer.json()["error"]["code"] == "AUTHENTICATION_FAILED"


def test_secure_storage_agent_registry_integration() -> None:
    registry = get_agent_registry()
    agent = registry.get("secure_storage_agent")
    assert isinstance(agent, SecureStorageAgent)

    descriptor = agent.describe()
    assert descriptor.phase.value == "active"
    assert descriptor.status == "active"

    # Preview contract remains safe when context is None
    preview_res = client.post("/api/v1/agents/secure_storage_agent/preview")
    assert preview_res.status_code == 200
    assert preview_res.json()["implemented"] is False

    # Direct execution with action context succeeds
    exec_res = agent.execute({"action": "overview"})
    assert exec_res.implemented is True
    assert exec_res.payload["integrity_status"] == "verified"
