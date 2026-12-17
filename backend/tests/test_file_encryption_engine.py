"""Tests for Phase 6 EncryptionEngine, AEAD/Hybrid/RSA file encryption, decryption, and tampering rejection."""

import base64
import secrets

import pytest
from fastapi.testclient import TestClient

from app.config import get_settings
from app.exceptions import DecryptionError, EncryptionError, FileValidationError
from app.main import app
from database.encrypted_file_store import get_encrypted_file_store
from database.key_metadata_store import get_key_metadata_store
from encryption.cipher_suite import generate_aes_256_key, generate_rsa_keypair, generate_unique_gcm_nonce
from encryption.engine import get_encryption_engine
from storage.vault_repository import get_vault_storage_repository

client = TestClient(app)


@pytest.fixture(autouse=True)
def isolated_vault_environment(tmp_path, monkeypatch) -> str:
    """Configure isolated temporary vault storage and test master key per test."""
    test_master_b64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    settings = get_settings()
    monkeypatch.setattr(settings, "vault_master_key", test_master_b64)
    monkeypatch.setattr(settings, "local_vault_storage_dir", str(tmp_path / "vault_blobs"))
    get_key_metadata_store().clear_memory()
    get_encrypted_file_store().clear_memory()
    yield test_master_b64
    get_key_metadata_store().clear_memory()
    get_encrypted_file_store().clear_memory()


def _assert_no_plaintext_keys(text: str) -> None:
    for marker in ("BEGIN RSA PRIVATE KEY", "BEGIN PRIVATE KEY", "protected_aes_key", "raw_key"):
        assert marker not in text


def test_aes_file_encryption_and_decryption_roundtrip() -> None:
    pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Title (Quarterly Report) >>\nendobj\n%%EOF"
    enc_res = client.post(
        "/api/v1/encryption/encrypt",
        files={"file": ("quarterly_report.pdf", pdf_bytes, "application/pdf")},
    )
    assert enc_res.status_code == 201
    _assert_no_plaintext_keys(enc_res.text)

    body = enc_res.json()
    assert body["encryption_performed"] is True
    assert body["recommendation"]["recommended_algorithm"] == "AES-256-GCM"

    meta = body["metadata"]
    assert meta["algorithm_used"] == "AES-256-GCM"
    assert meta["encryption_status"] == "encrypted"
    assert meta["nonce"] is not None
    assert meta["authentication_tag"] is not None

    # Stored blob on disk must not contain plaintext PDF bytes
    blob = get_vault_storage_repository().read_encrypted_blob(meta["encrypted_filename"])
    assert blob != pdf_bytes
    assert b"%PDF-1.4" not in blob

    # Metadata endpoint & Key Management integration
    meta_res = client.get(f"/api/v1/encryption/{meta['file_id']}/metadata")
    assert meta_res.status_code == 200
    assert meta_res.json()["key_id"] == meta["key_id"]

    key_meta_res = client.get(f"/api/v1/keys/{meta['key_id']}/metadata")
    assert key_meta_res.status_code == 200
    assert key_meta_res.json()["file_id"] == meta["file_id"]

    # Authenticated decryption returns exact original file bytes
    dec_res = client.post("/api/v1/encryption/decrypt", json={"file_id": meta["file_id"]})
    assert dec_res.status_code == 200
    assert dec_res.content == pdf_bytes
    assert "quarterly_report.pdf" in dec_res.headers.get("content-disposition", "")


def test_hybrid_file_encryption_and_decryption_roundtrip() -> None:
    secret_doc = b"Top confidential salary & financial ledger payload.\nLine 2."
    enc_res = client.post(
        "/api/v1/encryption/encrypt",
        files={"file": ("confidential_salary_ledger.txt", secret_doc, "text/plain")},
    )
    assert enc_res.status_code == 201
    _assert_no_plaintext_keys(enc_res.text)

    meta = enc_res.json()["metadata"]
    assert meta["algorithm_used"] == "HYBRID AES-RSA"
    assert meta["wrapped_aes_key_b64"] is not None
    assert meta["nonce"] is not None
    assert meta["authentication_tag"] is not None

    dec_res = client.post("/api/v1/encryption/decrypt", json={"file_id": meta["file_id"]})
    assert dec_res.status_code == 200
    assert dec_res.content == secret_doc


def test_rsa_small_payload_encryption_and_decryption() -> None:
    tiny_secret = b"api_bootstrap_token_v1"
    enc_res = client.post(
        "/api/v1/encryption/encrypt",
        files={"file": ("token.txt", tiny_secret, "text/plain")},
        data={"small_payload_key_wrap_only": "true"},
    )
    assert enc_res.status_code == 201
    meta = enc_res.json()["metadata"]
    assert meta["algorithm_used"] == "RSA-OAEP"

    dec_res = client.post("/api/v1/encryption/decrypt", json={"file_id": meta["file_id"]})
    assert dec_res.status_code == 200
    assert dec_res.content == tiny_secret


def test_rsa_oversized_payload_rejected_directly() -> None:
    engine = get_encryption_engine()
    public_pem, _ = generate_rsa_keypair(2048)

    with pytest.raises(EncryptionError):
        engine.encrypt_rsa_small_payload(plaintext=b"X" * 256, public_key_pem=public_pem)


def test_wrong_key_and_master_key_rejection() -> None:
    engine = get_encryption_engine()
    key_a = generate_aes_256_key()
    key_b = generate_aes_256_key()
    nonce = generate_unique_gcm_nonce()
    aad = b"file:aad:test"

    ciphertext, used_nonce, tag = engine.encrypt_aes(
        plaintext=b"sensitive bytes",
        aes_key=key_a,
        nonce=nonce,
        associated_data=aad,
    )
    with pytest.raises(DecryptionError):
        engine.decrypt_aes(
            ciphertext=ciphertext,
            nonce=used_nonce,
            tag=tag,
            aes_key=key_b,
            associated_data=aad,
        )

    # API round-trip with wrong VAULT_MASTER_KEY at decryption time
    enc_res = client.post(
        "/api/v1/encryption/encrypt",
        files={"file": ("notes.txt", b"hello secure vault", "text/plain")},
    )
    assert enc_res.status_code == 201
    file_id = enc_res.json()["metadata"]["file_id"]

    wrong_master = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    settings = get_settings()
    settings.vault_master_key = wrong_master

    dec_res = client.post("/api/v1/encryption/decrypt", json={"file_id": file_id})
    assert dec_res.status_code == 403
    assert dec_res.json()["error"]["code"] == "KEY_PROTECTION_ERROR"


def test_tampered_ciphertext_and_tag_verification() -> None:
    enc_res = client.post(
        "/api/v1/encryption/encrypt",
        files={"file": ("contract.txt", b"Signed contract terms", "text/plain")},
    )
    assert enc_res.status_code == 201
    meta = enc_res.json()["metadata"]

    # Modify 1 byte of the stored ciphertext blob
    storage = get_vault_storage_repository()
    blob_path = storage.base_dir / meta["encrypted_filename"]
    original_blob = blob_path.read_bytes()
    tampered_blob = bytes([original_blob[0] ^ 0xFF]) + original_blob[1:]
    blob_path.write_bytes(tampered_blob)

    dec_res = client.post("/api/v1/encryption/decrypt", json={"file_id": meta["file_id"]})
    assert dec_res.status_code == 400
    assert dec_res.json()["error"]["code"] == "DECRYPTION_ERROR"

    # Also verify AEAD tag fails even if ciphertext_sha256 in metadata were updated
    import hashlib

    stored_meta = get_encrypted_file_store().get(meta["file_id"])
    assert stored_meta is not None
    get_encrypted_file_store().save(
        stored_meta.model_copy(update={"ciphertext_sha256": hashlib.sha256(tampered_blob).hexdigest()})
    )
    dec_res_tag = client.post("/api/v1/encryption/decrypt", json={"file_id": meta["file_id"]})
    assert dec_res_tag.status_code == 400
    assert dec_res_tag.json()["error"]["code"] == "DECRYPTION_ERROR"


def test_corrupted_metadata_rejected() -> None:
    enc_res = client.post(
        "/api/v1/encryption/encrypt",
        files={"file": ("corrupt_meta_test.txt", b"payload", "text/plain")},
    )
    assert enc_res.status_code == 201
    file_id = enc_res.json()["metadata"]["file_id"]

    stored_meta = get_encrypted_file_store().get(file_id)
    assert stored_meta is not None
    get_encrypted_file_store().save(stored_meta.model_copy(update={"authentication_tag": "not-valid-base64!!!"}))

    dec_res = client.post("/api/v1/encryption/decrypt", json={"file_id": file_id})
    assert dec_res.status_code == 400
    assert dec_res.json()["error"]["code"] == "DECRYPTION_ERROR"


def test_empty_file_rejected_on_encrypt() -> None:
    enc_res = client.post(
        "/api/v1/encryption/encrypt",
        files={"file": ("empty.txt", b"", "text/plain")},
    )
    assert enc_res.status_code == 400
    assert enc_res.json()["error"]["code"] == "FILE_VALIDATION_ERROR"


def test_large_file_uses_hybrid_and_roundtrips() -> None:
    # > 5 MB triggers Hybrid AES-RSA (never direct RSA)
    large_pdf = b"%PDF-1.7\n" + (b"A" * (5 * 1024 * 1024 + 1024))
    enc_res = client.post(
        "/api/v1/encryption/encrypt",
        files={"file": ("large_blueprint.pdf", large_pdf, "application/pdf")},
        data={"small_payload_key_wrap_only": "true"},
    )
    assert enc_res.status_code == 201
    meta = enc_res.json()["metadata"]
    assert meta["algorithm_used"] == "HYBRID AES-RSA"

    dec_res = client.post("/api/v1/encryption/decrypt", json={"file_id": meta["file_id"]})
    assert dec_res.status_code == 200
    assert dec_res.content == large_pdf


def test_no_overwrite_existing_encrypted_blob_and_listing() -> None:
    storage = get_vault_storage_repository()
    storage.save_encrypted_blob("unique_blob.svenc", b"ciphertext")
    with pytest.raises(FileValidationError):
        storage.save_encrypted_blob("unique_blob.svenc", b"overwrite")

    client.post(
        "/api/v1/encryption/encrypt",
        files={"file": ("listed_doc.txt", b"content", "text/plain")},
    )
    list_res = client.get("/api/v1/encryption/files")
    assert list_res.status_code == 200
    assert list_res.json()["count"] == 1
    _assert_no_plaintext_keys(list_res.text)
