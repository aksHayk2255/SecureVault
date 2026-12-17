"""Tests for FastAPI health, versioning, CORS, and centralized error handling."""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_root_health() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "SecureVault-AI"


def test_v1_health_subsystems() -> None:
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] in {"ok", "degraded"}
    assert set(body["subsystems"].keys()) == {"crypto", "agents", "storage", "database"}
    assert body["subsystems"]["crypto"]["status"] == "healthy"
    assert body["subsystems"]["agents"]["status"] == "healthy"


def test_centralized_error_handling_for_vault_upload_validation() -> None:
    response = client.post(
        "/api/v1/vault/files",
        files={"file": ("unconfirmed.txt", b"hello", "text/plain")},
        data={"confirm_encryption": "false"},
    )
    assert response.status_code == 400
    body = response.json()
    assert body["success"] is False
    assert body["error"]["code"] == "FILE_VALIDATION_ERROR"


def test_security_headers_and_cors() -> None:
    response = client.get("/api/v1/health", headers={"Origin": "http://localhost:5173"})
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:5173"
    assert response.headers.get("x-content-type-options") == "nosniff"
    assert response.headers.get("x-frame-options") == "DENY"
