"""File analysis endpoints for SecureVault-AI API v1."""

from fastapi import APIRouter, File, UploadFile

from agents.file_analysis_agent import FileAnalysisAgent
from agents.registry import get_agent_registry
from app.config import get_settings
from app.exceptions import FileTooLargeError
from models.file_analysis import FileAnalysisResponse, SupportedTypesResponse

router = APIRouter(prefix="/files", tags=["Files"])


@router.get("/supported-types", response_model=SupportedTypesResponse, summary="List supported file types")
async def get_supported_types() -> SupportedTypesResponse:
    """Return supported file categories, extensions, and maximum upload size."""
    settings = get_settings()
    return SupportedTypesResponse(
        max_upload_size_mb=settings.max_upload_size_mb,
        categories=FileAnalysisAgent.get_supported_types(),
    )


@router.post("/analyze", response_model=FileAnalysisResponse, summary="Analyze an uploaded file")
async def analyze_uploaded_file(file: UploadFile = File(...)) -> FileAnalysisResponse:
    """Inspect uploaded file metadata, signatures, and preliminary sensitivity via FileAnalysisAgent.

    Does not encrypt or execute the uploaded file.
    """
    settings = get_settings()
    max_bytes = settings.max_upload_size_mb * 1024 * 1024

    # Read up to max_bytes + 1 so oversized uploads are rejected cleanly without unbounded buffering
    content = await file.read(max_bytes + 1)
    if len(content) > max_bytes:
        raise FileTooLargeError(
            message=f"Uploaded file exceeds maximum allowed size of {settings.max_upload_size_mb} MB.",
            details={"max_upload_size_mb": settings.max_upload_size_mb},
        )

    registry = get_agent_registry()
    agent = registry.get("file_analysis_agent")
    if not isinstance(agent, FileAnalysisAgent):  # pragma: no cover - defensive guard
        agent = FileAnalysisAgent()

    analysis = agent.analyze(
        filename=file.filename or "",
        content=content,
        declared_mime_type=file.content_type,
        max_size_bytes=max_bytes,
    )
    return FileAnalysisResponse(
        agent_id=agent.agent_id,
        analysis_status="completed",
        encryption_performed=False,
        analysis=analysis,
    )
