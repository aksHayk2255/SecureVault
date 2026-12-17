"""Tests for Phase 5 Key Management Agent, key protection, metadata storage, rotation, and security invariants."""

import base64
import secrets

import pytest
from fastapi.testclient import TestClient

from agents.key_management_agent import KeyManagementAgent
from agents.registry import get_agent_registry
from app.config import get_settings
from app.exceptions import KeyProtectionError
from app.main import app
from database.key_metadata_store import get_key_metadata_store
from encryption.cipher_suite import generate_rsa_keypair
from models.encryption_recommendation import (
    EncryptionRecommendationResult,
    KeyManagementRequirements,
    RecommendationSecurityLevel,
    RecommendedAlgorithm,
)

client = TestClient(app)


@pytest.fixture(autouse=True)
def configure_test_master_key(monkeypatch) -> str:
    """Provide an isolated ephemeral test master key via settings and clear memory store."""
    test_master_b64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    settings = get_settings()
    monkeypatch.setattr(settings, "vault_master_key", test_master_b64)
    get_key_metadata_store().clear_memory()
    yield test_master_b64
    get_key_metadata_store().clear_memory()


def _assert_no_secret_leak(payload_text: str) -> None:
    forbidden_markers = [
        "BEGIN RSA PRIVATE KEY",
        "BEGIN PRIVATE KEY",
        "protected_aes_key",
        "protected_rsa_private_key",
        "ciphertext_b64",
        "raw_key",
    ]
    for marker in forbidden_markers:
        assert marker not in payload_text


def test_aes_key_generation_and_unique_nonces() -> None:
    response = client.post(
        "/api/v1/keys/generate",
        json={"file_id": "file_aes_001", "algorithm": "AES-256-GCM"},
    )
    assert response.status_code == 201
    _assert_no_secret_leak(response.text)

    body = response.json()
    assert body["file_id"] == "file_aes_001"
    assert body["algorithm"] == "AES-256-GCM"
    assert body["key_version"] == 1
    assert body["status"] == "active"
    assert body["has_protected_key_material"] is True
    assert body["public_key_pem"] is None

    # Verify unique nonces issued per operation (never reused with same key)
    agent = get_agent_registry().get("key_management_agent")
    assert isinstance(agent, KeyManagementAgent)
    nonces = {agent.issue_encryption_nonce(body["key_id"]) for _ in range(10)}
    assert len(nonces) == 10
    assert all(len(n) == 12 for n in nonces)


def test_rsa_keypair_generation_2048_and_3072() -> None:
    for bits in (2048, 3072):
        response = client.post(
            "/api/v1/keys/generate",
            json={"file_id": f"file_rsa_{bits}", "algorithm": "RSA-OAEP", "rsa_key_bits": bits},
        )
        assert response.status_code == 201
        _assert_no_secret_leak(response.text)

        body = response.json()
        assert body["algorithm"] == "RSA-OAEP"
        assert body["rsa_key_bits"] == bits
        assert "BEGIN PUBLIC KEY" in body["public_key_pem"]


def test_hybrid_key_preparation_and_wrapping() -> None:
    # Hybrid with auto-generated RSA key pair
    res_auto = client.post(
        "/api/v1/keys/generate",
        json={"file_id": "file_hybrid_auto", "algorithm": "HYBRID AES-RSA", "rsa_key_bits": 2048},
    )
    assert res_auto.status_code == 201
    _assert_no_secret_leak(res_auto.text)
    body = res_auto.json()
    assert body["has_wrapped_aes_key"] is True
    assert "BEGIN PUBLIC KEY" in body["public_key_pem"]

    # Internal unwrap matches protected AES key
    agent = get_agent_registry().get("key_management_agent")
    assert isinstance(agent, KeyManagementAgent)
    aes_direct = agent.retrieve_aes_key(body["key_id"])
    aes_unwrapped = agent.unwrap_hybrid_aes_key(body["key_id"])
    assert len(aes_direct) == 32
    assert aes_direct == aes_unwrapped

    # Hybrid using an existing recipient public key
    recipient_pub, _ = generate_rsa_keypair(2048)
    res_recipient = client.post(
        "/api/v1/keys/generate",
        json={
            "file_id": "file_hybrid_recipient",
            "algorithm": "HYBRID AES-RSA",
            "recipient_public_key_pem": recipient_pub,
        },
    )
    assert res_recipient.status_code == 201
    assert res_recipient.json()["has_wrapped_aes_key"] is True


def test_key_protection_retrieval_and_wrong_master_key_rejected() -> None:
    agent = get_agent_registry().get("key_management_agent")
    assert isinstance(agent, KeyManagementAgent)

    meta = agent.generate_keys(file_id="protected_doc_1", algorithm=RecommendedAlgorithm.AES_256_GCM)
    unwrapped = agent.retrieve_aes_key(meta.key_id)
    assert len(unwrapped) == 32

    # Wrong master key must fail AEAD authentication tag verification
    wrong_master = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    with pytest.raises(KeyProtectionError):
        agent.retrieve_aes_key(meta.key_id, master_key=wrong_master)


def test_key_rotation_and_metadata_endpoint() -> None:
    gen_res = client.post(
        "/api/v1/keys/generate",
        json={"file_id": "rotatable_file", "algorithm": "AES-256-GCM"},
    )
    assert gen_res.status_code == 201
    key_v1 = gen_res.json()

    rot_res = client.post("/api/v1/keys/rotate", json={"key_id": key_v1["key_id"]})
    assert rot_res.status_code == 200
    _assert_no_secret_leak(rot_res.text)
    rot_body = rot_res.json()
    assert rot_body["previous_key_id"] == key_v1["key_id"]
    assert rot_body["previous_version"] == 1
    assert rot_body["rotated_key"]["key_version"] == 2
    assert rot_body["rotated_key"]["status"] == "active"

    # Previous key metadata now reports rotated + superseded_by
    meta_v1 = client.get(f"/api/v1/keys/{key_v1['key_id']}/metadata")
    assert meta_v1.status_code == 200
    _assert_no_secret_leak(meta_v1.text)
    assert meta_v1.json()["status"] == "rotated"
    assert meta_v1.json()["superseded_by"] == rot_body["rotated_key"]["key_id"]

    # Rotating an already-rotated key must be rejected
    re_rot = client.post("/api/v1/keys/rotate", json={"key_id": key_v1["key_id"]})
    assert re_rot.status_code == 400
    assert re_rot.json()["error"]["code"] == "KEY_MANAGEMENT_ERROR"


def test_invalid_key_requests_and_missing_master_key(monkeypatch) -> None:
    # Invalid file_id with traversal
    bad_file = client.post(
        "/api/v1/keys/generate",
        json={"file_id": "../etc/passwd", "algorithm": "AES-256-GCM"},
    )
    assert bad_file.status_code == 400
    assert bad_file.json()["error"]["code"] == "KEY_MANAGEMENT_ERROR"

    # Invalid RSA key size (1024-bit disallowed)
    bad_rsa = client.post(
        "/api/v1/keys/generate",
        json={"file_id": "file_bad_rsa", "algorithm": "RSA-OAEP", "rsa_key_bits": 1024},
    )
    assert bad_rsa.status_code == 400
    assert bad_rsa.json()["error"]["code"] == "KEY_MANAGEMENT_ERROR"

    # Unknown key_id returns 404
    missing_meta = client.get("/api/v1/keys/nonexistent_key/metadata")
    assert missing_meta.status_code == 404
    assert missing_meta.json()["error"]["code"] == "NOT_FOUND"

    # Unset master key fails cleanly without hardcoded fallback
    settings = get_settings()
    monkeypatch.setattr(settings, "vault_master_key", "")
    no_master = client.post(
        "/api/v1/keys/generate",
        json={"file_id": "file_no_master", "algorithm": "AES-256-GCM"},
    )
    assert no_master.status_code == 400
    assert no_master.json()["error"]["code"] == "KEY_MANAGEMENT_ERROR"


def test_stored_record_never_holds_plaintext_keys() -> None:
    res = client.post(
        "/api/v1/keys/generate",
        json={"file_id": "stored_check_file", "algorithm": "HYBRID AES-RSA"},
    )
    assert res.status_code == 201
    key_id = res.json()["key_id"]

    stored_record = get_key_metadata_store().get(key_id)
    assert stored_record is not None
    serialized = str(stored_record.model_dump(mode="json"))
    assert "BEGIN RSA PRIVATE KEY" not in serialized
    assert "BEGIN PRIVATE KEY" not in serialized
    assert stored_record.protected_aes_key is not None
    assert stored_record.protected_rsa_private_key is not None

    status_res = client.get("/api/v1/keys/status")
    assert status_res.status_code == 200
    _assert_no_secret_leak(status_res.text)
    assert status_res.json()["active_keys"] == 1


def test_key_management_agent_registry_and_recommendation_integration() -> None:
    registry = get_agent_registry()
    agent = registry.get("key_management_agent")
    descriptor = agent.describe()
    assert descriptor.phase.value == "active"
    assert descriptor.status == "active"

    recommendation = EncryptionRecommendationResult(
        recommended_algorithm=RecommendedAlgorithm.HYBRID_AES_RSA,
        algorithm_description="Hybrid AES-256-GCM + RSA-OAEP",
        selection_reason="Critical sensitivity test file.",
        security_level=RecommendationSecurityLevel.CRITICAL,
        file_analysis_reference={"sanitized_filename": "secret_keys.txt"},
        hybrid_recommended=True,
        key_management_requirements=KeyManagementRequirements(
            symmetric_key_bits=256,
            asymmetric_key_bits=2048,
            key_encapsulation_required=True,
            rotation_policy="Per-file DEK",
            summary="Envelope wrap DEK",
        ),
    )

    exec_result = agent.execute({"file_id": "rec_driven_001", "recommendation": recommendation})
    assert exec_result.implemented is True
    assert exec_result.payload["algorithm"] == "HYBRID AES-RSA"
    assert exec_result.payload["has_wrapped_aes_key"] is True
