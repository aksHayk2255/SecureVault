"""Pydantic schemas for the File Analysis Agent and `/api/v1/files` endpoints."""

from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional

from pydantic import BaseModel, Field


class FileCategory(str, Enum):
    """Supported high-level file classifications."""

    DOCUMENTS = "Documents"
    IMAGES = "Images"
    VIDEOS = "Videos"
    AUDIO = "Audio"
    ARCHIVES = "Archives"
    CODE = "Code"
    OTHER = "Other"


class SensitivityLevel(str, Enum):
    """Rule-based preliminary sensitivity levels."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class FileValidityDetails(BaseModel):
    """Structured security and integrity checks performed on an uploaded file."""

    is_valid: bool
    signature_checked: bool
    signature_matched: Optional[bool] = None
    filename_sanitized: bool = False
    warnings: List[str] = Field(default_factory=list)


class FileAnalysisResult(BaseModel):
    """Structured file analysis report consumed by downstream agents (e.g. Encryption Recommendation Agent)."""

    original_filename: str
    sanitized_filename: str
    file_extension: str
    mime_type: str
    declared_mime_type: Optional[str] = None
    file_size: int = Field(ge=0)
    file_category: FileCategory
    sensitivity_level: SensitivityLevel
    sensitivity_reasons: List[str] = Field(default_factory=list)
    sensitivity_disclaimer: str = (
        "Filename-based sensitivity detection is preliminary and does not guarantee "
        "that file contents are safe or sensitive."
    )
    upload_timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    file_validity: FileValidityDetails
    sha256_digest: str


class FileAnalysisResponse(BaseModel):
    """API response envelope returned by `POST /api/v1/files/analyze`."""

    agent_id: str = "file_analysis_agent"
    analysis_status: str = "completed"
    encryption_performed: bool = False
    analysis: FileAnalysisResult


class SupportedTypesResponse(BaseModel):
    """Supported file categories, extensions, and upload policy limits."""

    max_upload_size_mb: int
    categories: Dict[str, List[str]]
