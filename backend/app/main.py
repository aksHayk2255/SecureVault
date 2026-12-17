"""FastAPI application factory and entrypoint for SecureVault-AI."""

from contextlib import asynccontextmanager
from typing import AsyncIterator, Dict

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.router import api_v1_router
from app.config import get_settings, validate_startup_configuration
from app.exceptions import register_exception_handlers
from app.logging import configure_logging
from database.firestore_client import get_firestore_manager
from utils.security_headers import SecurityHeadersMiddleware


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize logging and validate security & external integrations on startup."""
    settings = get_settings()
    logger = configure_logging(settings.log_level)
    logger.info("Starting %s v%s (%s)", settings.app_name, settings.app_version, settings.environment)

    validate_startup_configuration(settings)

    db_status, db_detail = get_firestore_manager().health_status()
    logger.info("Firestore status: %s (%s)", db_status, db_detail)
    yield
    logger.info("Shutting down %s", settings.app_name)


def create_app() -> FastAPI:
    """Construct and configure the FastAPI application instance."""
    settings = get_settings()

    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="AI-assisted secure file locker built on a modular multi-agent architecture.",
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None if settings.is_production else "/redoc",
        openapi_url=None if settings.is_production else f"{settings.api_v1_prefix}/openapi.json",
        lifespan=lifespan,
    )

    allowed_headers = ["Authorization", "Content-Type", "X-Vault-Session"]
    if not settings.is_production:
        allowed_headers.append("X-Vault-User")

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=allowed_headers,
    )
    application.add_middleware(SecurityHeadersMiddleware)

    register_exception_handlers(application)

    application.include_router(api_v1_router, prefix=settings.api_v1_prefix)

    @application.get("/health", tags=["Health"], summary="Root liveness probe")
    async def root_health() -> Dict[str, str]:
        return {
            "status": "ok",
            "service": settings.app_name,
            "version": settings.app_version,
            "api_v1_health": f"{settings.api_v1_prefix}/health",
        }

    return application


app = create_app()
