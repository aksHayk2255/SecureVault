"""Top-level API router aggregator."""

from fastapi import APIRouter

from api.v1.agents import router as agents_router
from api.v1.auth import router as auth_router
from api.v1.encryption import router as encryption_router
from api.v1.files import router as files_router
from api.v1.health import router as health_router
from api.v1.keys import router as keys_router
from api.v1.notifications import router as notifications_router
from api.v1.security import router as security_router
from api.v1.storage import router as storage_router
from api.v1.vault import router as vault_router

api_v1_router = APIRouter()
api_v1_router.include_router(health_router)
api_v1_router.include_router(auth_router)
api_v1_router.include_router(agents_router)
api_v1_router.include_router(files_router)
api_v1_router.include_router(encryption_router)
api_v1_router.include_router(keys_router)
api_v1_router.include_router(storage_router)
api_v1_router.include_router(security_router)
api_v1_router.include_router(notifications_router)
api_v1_router.include_router(vault_router)
