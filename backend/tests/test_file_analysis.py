"""Tests for Phase 3 File Analysis Agent, validation, API endpoints, and registry integration."""

from fastapi.testclient import TestClient

from agents.registry import get_agent_registry
from app.config import get_settings
from app.main import app

client = TestClient(app)


def test_supported_types_endpoint() -> None:
    response = client.get("/api/v1/files/supported-types")
    assert response.status_code == 200
    body = response.json()
    assert body["max_upload_size_mb"] >= 1
    assert set(body["categories"].keys()) == {
        "Documents",
        "Images",
        "Videos",
        "Audio",
        "Archives",
        "Code",
        "Other",
    }
    assert "pdf" in body["categories"]["Documents"]
    assert "png" in body["categories"]["Images"]


def test_pdf_analysis() -> None:
    pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF"
    response = client.post(
        "/api/v1/files/analyze",
        files={"file": ("quarterly_report.pdf", pdf_bytes, "application/pdf")},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["agent_id"] == "file_analysis_agent"
    assert body["encryption_performed"] is False

    analysis = body["analysis"]
    assert analysis["original_filename"] == "quarterly_report.pdf"
    assert analysis["sanitized_filename"] == "quarterly_report.pdf"
    assert analysis["file_extension"] == "pdf"
    assert analysis["mime_type"] == "application/pdf"
    assert analysis["file_size"] == len(pdf_bytes)
    assert analysis["file_category"] == "Documents"
    assert analysis["sensitivity_level"] == "MEDIUM"
    assert analysis["file_validity"]["is_valid"] is True
    assert analysis["file_validity"]["signature_checked"] is True
    assert analysis["file_validity"]["signature_matched"] is True
    assert "preliminary" in analysis["sensitivity_disclaimer"].lower()


def test_image_analysis() -> None:
    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00"
    response = client.post(
        "/api/v1/files/analyze",
        files={"file": ("avatar_photo.png", png_bytes, "image/png")},
    )
    assert response.status_code == 200
    analysis = response.json()["analysis"]
    assert analysis["file_extension"] == "png"
    assert analysis["mime_type"] == "image/png"
    assert analysis["file_category"] == "Images"
    assert analysis["sensitivity_level"] == "LOW"
    assert analysis["file_validity"]["signature_matched"] is True


def test_unknown_extension_classified_as_other() -> None:
    raw_bytes = b"Custom binary payload 12345"
    response = client.post(
        "/api/v1/files/analyze",
        files={"file": ("telemetry_snapshot.xyz", raw_bytes, "application/octet-stream")},
    )
    assert response.status_code == 200
    analysis = response.json()["analysis"]
    assert analysis["file_extension"] == "xyz"
    assert analysis["file_category"] == "Other"
    assert analysis["sensitivity_level"] == "LOW"
    assert analysis["file_validity"]["is_valid"] is True
    assert any("Other" in w for w in analysis["file_validity"]["warnings"])


def test_empty_file_rejected() -> None:
    response = client.post(
        "/api/v1/files/analyze",
        files={"file": ("empty.txt", b"", "text/plain")},
    )
    assert response.status_code == 400
    body = response.json()
    assert body["success"] is False
    assert body["error"]["code"] == "FILE_VALIDATION_ERROR"


def test_oversized_file_rejected(monkeypatch) -> None:
    settings = get_settings()
    monkeypatch.setattr(settings, "max_upload_size_mb", 1)
    oversized_bytes = b"A" * (1024 * 1024 + 10)

    response = client.post(
        "/api/v1/files/analyze",
        files={"file": ("large_notes.txt", oversized_bytes, "text/plain")},
    )
    assert response.status_code == 413
    body = response.json()
    assert body["success"] is False
    assert body["error"]["code"] == "FILE_TOO_LARGE"


def test_suspicious_filenames_sensitivity_and_sanitization() -> None:
    # HIGH sensitivity keyword
    res_high = client.post(
        "/api/v1/files/analyze",
        files={"file": ("company_confidential_salary.txt", b"Annual summary", "text/plain")},
    )
    assert res_high.status_code == 200
    assert res_high.json()["analysis"]["sensitivity_level"] == "HIGH"

    # CRITICAL sensitivity keyword + path traversal sanitization
    res_critical = client.post(
        "/api/v1/files/analyze",
        files={"file": ("../../backup_private_keys.txt", b"redacted placeholder", "text/plain")},
    )
    assert res_critical.status_code == 200
    analysis = res_critical.json()["analysis"]
    assert analysis["sensitivity_level"] == "CRITICAL"
    assert analysis["sanitized_filename"] == "backup_private_keys.txt"
    assert analysis["file_validity"]["filename_sanitized"] is True

    # Deceptive double extension with executable segment must be rejected
    res_double_ext = client.post(
        "/api/v1/files/analyze",
        files={"file": ("invoice.pdf.exe", b"MZdummy", "application/octet-stream")},
    )
    assert res_double_ext.status_code == 400
    assert res_double_ext.json()["error"]["code"] == "FILE_VALIDATION_ERROR"


def test_invalid_mime_types_and_signature_spoofing_rejected() -> None:
    pdf_bytes = b"%PDF-1.4\n%%EOF"

    # Mismatched MIME type for PDF
    res_mismatch = client.post(
        "/api/v1/files/analyze",
        files={"file": ("report.pdf", pdf_bytes, "image/png")},
    )
    assert res_mismatch.status_code == 400
    assert res_mismatch.json()["error"]["code"] == "FILE_VALIDATION_ERROR"

    # Blocked executable MIME type
    res_exec_mime = client.post(
        "/api/v1/files/analyze",
        files={"file": ("payload.dat", b"data", "application/x-msdownload")},
    )
    assert res_exec_mime.status_code == 400
    assert res_exec_mime.json()["error"]["code"] == "FILE_VALIDATION_ERROR"

    # Spoofed PDF containing PE executable bytes (MZ)
    res_spoof = client.post(
        "/api/v1/files/analyze",
        files={"file": ("innocent.pdf", b"MZ\x90\x00fake_pe_binary", "application/pdf")},
    )
    assert res_spoof.status_code == 400
    assert res_spoof.json()["error"]["code"] == "FILE_VALIDATION_ERROR"


def test_file_analysis_agent_registry_integration() -> None:
    registry = get_agent_registry()
    agent = registry.get("file_analysis_agent")
    descriptor = agent.describe()
    assert descriptor.phase.value == "active"
    assert descriptor.status == "active"

    result = agent.execute(
        {
            "filename": "recovery_codes_vault.txt",
            "content": b"code-1 code-2",
            "declared_mime_type": "text/plain",
        }
    )
    assert result.implemented is True
    assert result.payload["sensitivity_level"] == "CRITICAL"
    assert result.payload["file_category"] == "Documents"
