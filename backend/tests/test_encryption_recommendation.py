"""Tests for Phase 4 Encryption Recommendation Agent, API workflow, and registry integration."""

from fastapi.testclient import TestClient

from agents.registry import get_agent_registry
from app.main import app
from models.file_analysis import (
    FileAnalysisResult,
    FileCategory,
    FileValidityDetails,
    SensitivityLevel,
)

client = TestClient(app)


def _sample_analysis(
    *,
    filename: str = "sample.txt",
    file_size: int = 1024,
    category: FileCategory = FileCategory.DOCUMENTS,
    sensitivity: SensitivityLevel = SensitivityLevel.MEDIUM,
    is_valid: bool = True,
) -> FileAnalysisResult:
    return FileAnalysisResult(
        original_filename=filename,
        sanitized_filename=filename,
        file_extension=filename.rsplit(".", 1)[-1] if "." in filename else "",
        mime_type="text/plain",
        declared_mime_type="text/plain",
        file_size=file_size,
        file_category=category,
        sensitivity_level=sensitivity,
        file_validity=FileValidityDetails(
            is_valid=is_valid,
            signature_checked=True,
            signature_matched=is_valid,
        ),
        sha256_digest="0" * 64,
    )


def test_low_sensitivity_file_recommends_aes() -> None:
    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00"
    response = client.post(
        "/api/v1/encryption/recommend",
        files={"file": ("wallpaper.png", png_bytes, "image/png")},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["encryption_performed"] is False
    assert body["analysis"]["sensitivity_level"] == "LOW"
    rec = body["recommendation"]
    assert rec["recommended_algorithm"] == "AES-256-GCM"
    assert rec["hybrid_recommended"] is False
    assert rec["security_level"] == "STANDARD"
    assert rec["key_management_requirements"]["symmetric_key_bits"] == 256


def test_medium_sensitivity_file_recommends_aes() -> None:
    pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF"
    response = client.post(
        "/api/v1/encryption/recommend",
        files={"file": ("meeting_notes.pdf", pdf_bytes, "application/pdf")},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["analysis"]["sensitivity_level"] == "MEDIUM"
    assert body["recommendation"]["recommended_algorithm"] == "AES-256-GCM"
    assert body["recommendation"]["hybrid_recommended"] is False


def test_high_sensitivity_file_recommends_hybrid() -> None:
    response = client.post(
        "/api/v1/encryption/recommend",
        files={"file": ("confidential_salary_sheet.txt", b"confidential", "text/plain")},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["analysis"]["sensitivity_level"] == "HIGH"
    rec = body["recommendation"]
    assert rec["recommended_algorithm"] == "HYBRID AES-RSA"
    assert rec["hybrid_recommended"] is True
    assert rec["security_level"] == "HIGH"
    assert rec["key_management_requirements"]["key_encapsulation_required"] is True


def test_critical_sensitivity_file_recommends_hybrid() -> None:
    response = client.post(
        "/api/v1/encryption/recommend",
        files={"file": ("prod_private_key_backup.txt", b"secret material", "text/plain")},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["analysis"]["sensitivity_level"] == "CRITICAL"
    rec = body["recommendation"]
    assert rec["recommended_algorithm"] == "HYBRID AES-RSA"
    assert rec["hybrid_recommended"] is True
    assert rec["security_level"] == "CRITICAL"


def test_rsa_recommendation_respects_payload_limitations() -> None:
    tiny_analysis = _sample_analysis(filename="session_token.txt", file_size=64, sensitivity=SensitivityLevel.LOW)
    res_small = client.post(
        "/api/v1/encryption/recommend-from-analysis",
        json={
            "analysis": tiny_analysis.model_dump(mode="json"),
            "intended_for_sharing": False,
            "small_payload_key_wrap_only": True,
        },
    )
    assert res_small.status_code == 200
    small_rec = res_small.json()
    assert small_rec["recommended_algorithm"] == "RSA-OAEP"
    assert small_rec["hybrid_recommended"] is False
    assert "small payloads" in small_rec["algorithm_description"].lower()

    # Exceeding 190 bytes must NEVER select direct RSA-OAEP
    oversized_for_rsa = _sample_analysis(filename="token_bundle.txt", file_size=256, sensitivity=SensitivityLevel.LOW)
    res_exceeded = client.post(
        "/api/v1/encryption/recommend-from-analysis",
        json={
            "analysis": oversized_for_rsa.model_dump(mode="json"),
            "intended_for_sharing": False,
            "small_payload_key_wrap_only": True,
        },
    )
    assert res_exceeded.status_code == 200
    assert res_exceeded.json()["recommended_algorithm"] == "HYBRID AES-RSA"


def test_large_files_never_use_direct_rsa() -> None:
    large_analysis = _sample_analysis(
        filename="archive_media.png",
        file_size=10 * 1024 * 1024,
        category=FileCategory.IMAGES,
        sensitivity=SensitivityLevel.LOW,
    )
    response = client.post(
        "/api/v1/encryption/recommend-from-analysis",
        json={
            "analysis": large_analysis.model_dump(mode="json"),
            "intended_for_sharing": True,
            "small_payload_key_wrap_only": True,
        },
    )
    assert response.status_code == 200
    rec = response.json()
    assert rec["recommended_algorithm"] == "HYBRID AES-RSA"
    assert rec["hybrid_recommended"] is True


def test_invalid_files_cannot_receive_recommendations() -> None:
    invalid_analysis = _sample_analysis(filename="corrupted.pdf", file_size=128, is_valid=False)
    response = client.post(
        "/api/v1/encryption/recommend-from-analysis",
        json={"analysis": invalid_analysis.model_dump(mode="json")},
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "FILE_VALIDATION_ERROR"

    # Empty upload on /recommend also fails cleanly before recommendation
    empty_res = client.post(
        "/api/v1/encryption/recommend",
        files={"file": ("empty.txt", b"", "text/plain")},
    )
    assert empty_res.status_code == 400
    assert empty_res.json()["error"]["code"] == "FILE_VALIDATION_ERROR"


def test_encryption_recommendation_agent_registry_integration() -> None:
    registry = get_agent_registry()
    agent = registry.get("encryption_recommendation_agent")
    descriptor = agent.describe()
    assert descriptor.phase.value == "active"
    assert descriptor.status == "active"

    analysis = _sample_analysis(filename="shared_design.pdf", file_size=2048, sensitivity=SensitivityLevel.MEDIUM)
    exec_result = agent.execute({"analysis": analysis, "intended_for_sharing": True})
    assert exec_result.implemented is True
    assert exec_result.payload["recommended_algorithm"] == "HYBRID AES-RSA"
    assert exec_result.payload["hybrid_recommended"] is True
