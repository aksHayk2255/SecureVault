"""Health check endpoints for SecureVault-AI API v1."""

from fastapi import APIRouter

from agents.registry import get_agent_registry
from app.config import get_settings
from database.firestore_client import get_firestore_manager
from encryption.cipher_suite import CipherAlgorithm
from models.common import HealthResponse, ServiceStatus
from storage.vault_repository import get_vault_storage_repository

router = APIRouter(prefix="/health", tags=["Health"])


@router.get("", response_model=HealthResponse, summary="Check API and subsystem health")
async def get_health() -> HealthResponse:
    """Report overall API health and readiness of crypto, agents, storage, and Firestore."""
    settings = get_settings()
    registry = get_agent_registry()
    storage = get_vault_storage_repository()
    firestore = get_firestore_manager()

    storage_status, storage_detail = storage.health_status()
    db_status, db_detail = firestore.health_status()

    subsystems = {
        "crypto": ServiceStatus(
            status="healthy",
            detail=f"PyCryptodome AEAD ready ({', '.join(a.value for a in CipherAlgorithm)})",
        ),
        "agents": ServiceStatus(
            status="healthy",
            detail=f"{registry.count()} independent agent modules registered in foundation mode",
        ),
        "storage": ServiceStatus(
            status=storage_status,  # type: ignore[arg-type]
            detail=storage_detail,
        ),
        "database": ServiceStatus(
            status=db_status,  # type: ignore[arg-type]
            detail=db_detail,
        ),
    }

    overall_status = "degraded" if db_status == "degraded" else "ok"

    return HealthResponse(
        status=overall_status,
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.environment,
        subsystems=subsystems,
    )
