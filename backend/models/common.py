"""Common API response models."""

from datetime import datetime, timezone
from typing import Dict, Literal

from pydantic import BaseModel, Field


class ServiceStatus(BaseModel):
    """Health details for a single subsystem (database, crypto, agents, storage)."""

    status: Literal["healthy", "degraded", "unconfigured"]
    detail: str


class HealthResponse(BaseModel):
    """Top-level health check payload returned by `/api/v1/health`."""

    status: Literal["ok", "degraded"]
    service: str
    version: str
    environment: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    subsystems: Dict[str, ServiceStatus]
