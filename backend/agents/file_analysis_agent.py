"""File Analysis Agent module (independent).

Provides format classification, security validation (size, extension, MIME,
filename sanitization, magic-byte signatures), and preliminary rule-based
sensitivity classification.

NOTE: Filename-based sensitivity detection is preliminary and does NOT
guarantee that file contents are safe or sensitive.
"""

import hashlib
import mimetypes
import re
from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from agents.base import BaseAgent
from app.config import get_settings
from app.exceptions import FileTooLargeError, FileValidationError
from models.agent import AgentExecutionResult, AgentLifecyclePhase
from models.file_analysis import (
    FileAnalysisResult,
    FileCategory,
    FileValidityDetails,
    SensitivityLevel,
)
from utils.validators import (
    BLOCKED_EXECUTABLE_EXTENSIONS,
    BLOCKED_EXECUTABLE_MIMES,
    extract_extension,
    inspect_filename_anomalies,
    is_valid_mime_syntax,
    sanitize_filename,
)

CATEGORY_EXTENSIONS: Dict[FileCategory, Tuple[str, ...]] = {
    FileCategory.DOCUMENTS: ("pdf", "doc", "docx", "txt", "xlsx", "pptx"),
    FileCategory.IMAGES: ("jpg", "jpeg", "png", "gif", "webp"),
    FileCategory.VIDEOS: ("mp4", "avi", "mkv"),
    FileCategory.AUDIO: ("mp3", "wav"),
    FileCategory.ARCHIVES: ("zip", "rar", "7z"),
    FileCategory.CODE: ("py", "js", "java", "cpp", "html", "css"),
    FileCategory.OTHER: (),
}

EXTENSION_TO_CATEGORY: Dict[str, FileCategory] = {
    ext: category
    for category, extensions in CATEGORY_EXTENSIONS.items()
    for ext in extensions
}

ALLOWED_MIMES_BY_EXTENSION: Dict[str, FrozenSet[str]] = {
    "pdf": frozenset({"application/pdf"}),
    "doc": frozenset({"application/msword"}),
    "docx": frozenset({"application/vnd.openxmlformats-officedocument.wordprocessingml.document"}),
    "txt": frozenset({"text/plain"}),
    "xlsx": frozenset({"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}),
    "pptx": frozenset({"application/vnd.openxmlformats-officedocument.presentationml.presentation"}),
    "jpg": frozenset({"image/jpeg"}),
    "jpeg": frozenset({"image/jpeg"}),
    "png": frozenset({"image/png"}),
    "gif": frozenset({"image/gif"}),
    "webp": frozenset({"image/webp"}),
    "mp4": frozenset({"video/mp4"}),
    "avi": frozenset({"video/x-msvideo", "video/avi"}),
    "mkv": frozenset({"video/x-matroska"}),
    "mp3": frozenset({"audio/mpeg", "audio/mp3"}),
    "wav": frozenset({"audio/wav", "audio/x-wav", "audio/wave"}),
    "zip": frozenset({"application/zip", "application/x-zip-compressed"}),
    "rar": frozenset({"application/vnd.rar", "application/x-rar-compressed"}),
    "7z": frozenset({"application/x-7z-compressed"}),
    "py": frozenset({"text/x-python", "text/plain", "application/x-python-code"}),
    "js": frozenset({"application/javascript", "text/javascript", "text/plain"}),
    "java": frozenset({"text/x-java-source", "text/plain"}),
    "cpp": frozenset({"text/x-c++src", "text/x-c", "text/plain"}),
    "html": frozenset({"text/html", "text/plain"}),
    "css": frozenset({"text/css", "text/plain"}),
}

CANONICAL_MIME_BY_EXTENSION: Dict[str, str] = {
    "pdf": "application/pdf",
    "doc": "application/msword",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "txt": "text/plain",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "png": "image/png",
    "gif": "image/gif",
    "webp": "image/webp",
    "mp4": "video/mp4",
    "avi": "video/x-msvideo",
    "mkv": "video/x-matroska",
    "mp3": "audio/mpeg",
    "wav": "audio/wav",
    "zip": "application/zip",
    "rar": "application/vnd.rar",
    "7z": "application/x-7z-compressed",
    "py": "text/x-python",
    "js": "application/javascript",
    "java": "text/x-java-source",
    "cpp": "text/x-c++src",
    "html": "text/html",
    "css": "text/css",
}

TEXT_EXTENSIONS = frozenset({"txt", "py", "js", "java", "cpp", "html", "css"})

EXECUTABLE_SIGNATURES: Tuple[Tuple[bytes, str], ...] = (
    (b"MZ", "Windows PE/DOS executable"),
    (b"\x7fELF", "ELF executable"),
    (b"\xfe\xed\xfa\xce", "Mach-O executable"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit executable"),
    (b"\xcf\xfa\xed\xfe", "Mach-O reverse-endian executable"),
)

CRITICAL_KEYWORDS: Tuple[str, ...] = (
    "password",
    "passwords",
    "passwd",
    "private key",
    "secret key",
    "recovery code",
    "recovery codes",
    "seed phrase",
    "backup codes",
    "id rsa",
    "id ed25519",
    "api key",
    "apikey",
    "master key",
)

HIGH_KEYWORDS: Tuple[str, ...] = (
    "confidential",
    "financial",
    "personal",
    "salary",
    "identity",
    "private",
    "credential",
    "credentials",
    "passport",
    "ssn",
    "tax",
    "bank",
)

_TOKEN_SEPARATOR_RE = re.compile(r"[^a-z0-9]+")


def _check_magic_signature(extension: str, content: bytes) -> Tuple[bool, Optional[bool], Optional[str]]:
    """Validate file header signatures where practical.

    Returns `(signature_checked, signature_matched, failure_reason)`.
    """
    if extension in {"pdf"}:
        matched = content.startswith(b"%PDF-")
        return True, matched, None if matched else "File bytes do not match PDF magic signature (%PDF-)."

    if extension in {"png"}:
        matched = content.startswith(b"\x89PNG\r\n\x1a\n")
        return True, matched, None if matched else "File bytes do not match PNG magic signature."

    if extension in {"jpg", "jpeg"}:
        matched = content.startswith(b"\xff\xd8\xff")
        return True, matched, None if matched else "File bytes do not match JPEG magic signature."

    if extension == "gif":
        matched = content.startswith((b"GIF87a", b"GIF89a"))
        return True, matched, None if matched else "File bytes do not match GIF magic signature."

    if extension == "webp":
        matched = len(content) >= 12 and content[:4] == b"RIFF" and content[8:12] == b"WEBP"
        return True, matched, None if matched else "File bytes do not match WebP RIFF/WEBP signature."

    if extension in {"zip", "docx", "xlsx", "pptx"}:
        matched = content.startswith((b"PK\x03\x04", b"PK\x05\x06"))
        return True, matched, None if matched else f"File bytes do not match ZIP/OOXML signature for .{extension}."

    if extension == "doc":
        matched = content.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
        return True, matched, None if matched else "File bytes do not match legacy DOC OLE2 signature."

    if extension == "rar":
        matched = content.startswith(b"Rar!\x1a\x07")
        return True, matched, None if matched else "File bytes do not match RAR signature."

    if extension == "7z":
        matched = content.startswith(b"7z\xbc\xaf\x27\x1c")
        return True, matched, None if matched else "File bytes do not match 7z signature."

    if extension == "mp4":
        matched = len(content) >= 8 and content[4:8] == b"ftyp"
        return True, matched, None if matched else "File bytes do not match MP4 ftyp box signature."

    if extension == "avi":
        matched = len(content) >= 12 and content[:4] == b"RIFF" and content[8:12] == b"AVI "
        return True, matched, None if matched else "File bytes do not match AVI RIFF signature."

    if extension == "mkv":
        matched = content.startswith(b"\x1a\x45\xdf\xa3")
        return True, matched, None if matched else "File bytes do not match Matroska EBML signature."

    if extension == "wav":
        matched = len(content) >= 12 and content[:4] == b"RIFF" and content[8:12] == b"WAVE"
        return True, matched, None if matched else "File bytes do not match WAV RIFF/WAVE signature."

    if extension == "mp3":
        matched = content.startswith(b"ID3") or (
            len(content) >= 2 and content[0] == 0xFF and (content[1] & 0xE0) == 0xE0
        )
        return True, matched, None if matched else "File bytes do not match MP3 ID3/frame signature."

    if extension in TEXT_EXTENSIONS:
        if b"\x00" in content:
            return True, False, f"Binary null bytes detected in .{extension} text/source file."
        try:
            content.decode("utf-8")
        except UnicodeDecodeError:
            return True, False, f"File bytes for .{extension} are not valid UTF-8 text."
        return True, True, None

    return False, None, None


class FileAnalysisAgent(BaseAgent):
    """Analyses uploaded files for classification, security validity, and preliminary sensitivity."""

    agent_id = "file_analysis_agent"
    name = "File Analysis Agent"
    responsibility = "Classify file types, validate file security headers, and assign preliminary sensitivity."
    phase = AgentLifecyclePhase.ACTIVE
    capabilities = [
        "file_type_classification",
        "mime_and_signature_validation",
        "filename_sanitization",
        "preliminary_sensitivity_scoring",
    ]

    @staticmethod
    def get_supported_types() -> Dict[str, List[str]]:
        """Return mapping of supported file categories to extensions."""
        return {category.value: list(exts) for category, exts in CATEGORY_EXTENSIONS.items()}

    def _classify_sensitivity(
        self,
        sanitized_name: str,
        category: FileCategory,
    ) -> Tuple[SensitivityLevel, List[str]]:
        """Classify preliminary sensitivity from filename keywords and category."""
        normalized_tokens = _TOKEN_SEPARATOR_RE.sub(" ", sanitized_name.lower()).strip()

        matched_critical = [kw for kw in CRITICAL_KEYWORDS if kw in normalized_tokens]
        if matched_critical:
            return (
                SensitivityLevel.CRITICAL,
                [f"Filename matched critical sensitivity indicator: '{kw}'." for kw in matched_critical],
            )

        matched_high = [kw for kw in HIGH_KEYWORDS if kw in normalized_tokens]
        if matched_high:
            return (
                SensitivityLevel.HIGH,
                [f"Filename matched high sensitivity indicator: '{kw}'." for kw in matched_high],
            )

        if category in {FileCategory.DOCUMENTS, FileCategory.CODE, FileCategory.ARCHIVES}:
            return (
                SensitivityLevel.MEDIUM,
                [f"Category '{category.value}' defaults to MEDIUM work-document sensitivity."],
            )

        return (
            SensitivityLevel.LOW,
            [f"Category '{category.value}' defaults to LOW non-sensitive media/other tier."],
        )

    def analyze(
        self,
        filename: str,
        content: bytes,
        declared_mime_type: Optional[str] = None,
        max_size_bytes: Optional[int] = None,
    ) -> FileAnalysisResult:
        """Validate and analyze an uploaded file payload without executing it."""
        settings = get_settings()
        limit_bytes = max_size_bytes if max_size_bytes is not None else settings.max_upload_size_mb * 1024 * 1024

        if not filename or not filename.strip():
            raise FileValidationError("Uploaded file must include a non-empty filename.")

        anomalies = inspect_filename_anomalies(filename)
        if any("null byte" in w.lower() or "double extension" in w.lower() for w in anomalies):
            raise FileValidationError(
                message="Suspicious filename pattern rejected.",
                details={"filename": filename, "reasons": anomalies},
            )

        sanitized = sanitize_filename(filename)
        extension = extract_extension(sanitized)

        if extension in BLOCKED_EXECUTABLE_EXTENSIONS:
            raise FileValidationError(
                message=f"Executable extension '.{extension}' is not permitted.",
                details={"extension": extension},
            )

        file_size = len(content)
        if file_size == 0:
            raise FileValidationError("Empty files (0 bytes) cannot be analyzed or stored.")

        if file_size > limit_bytes:
            raise FileTooLargeError(
                message=f"File size ({file_size} bytes) exceeds maximum allowed limit ({limit_bytes} bytes).",
                details={"file_size": file_size, "max_size_bytes": limit_bytes},
            )

        for sig_bytes, sig_label in EXECUTABLE_SIGNATURES:
            if content.startswith(sig_bytes):
                raise FileValidationError(
                    message=f"Executable binary signature detected ({sig_label}); files cannot be executable.",
                    details={"detected_signature": sig_label},
                )

        normalized_declared_mime: Optional[str] = None
        if declared_mime_type is not None and declared_mime_type.strip():
            normalized_declared_mime = declared_mime_type.split(";", 1)[0].strip().lower()
            if not is_valid_mime_syntax(normalized_declared_mime):
                raise FileValidationError(
                    message=f"Invalid MIME type format: '{declared_mime_type}'.",
                    details={"declared_mime_type": declared_mime_type},
                )
            if normalized_declared_mime in BLOCKED_EXECUTABLE_MIMES:
                raise FileValidationError(
                    message=f"Executable MIME type '{normalized_declared_mime}' is blocked.",
                    details={"declared_mime_type": normalized_declared_mime},
                )

        allowed_mimes = ALLOWED_MIMES_BY_EXTENSION.get(extension)
        if normalized_declared_mime and allowed_mimes is not None:
            if normalized_declared_mime != "application/octet-stream" and normalized_declared_mime not in allowed_mimes:
                raise FileValidationError(
                    message=(
                        f"MIME type '{normalized_declared_mime}' does not match "
                        f"file extension '.{extension}'."
                    ),
                    details={
                        "extension": extension,
                        "declared_mime_type": normalized_declared_mime,
                        "expected_mimes": sorted(allowed_mimes),
                    },
                )

        sig_checked, sig_matched, sig_error = _check_magic_signature(extension, content)
        if sig_checked and sig_matched is False:
            raise FileValidationError(
                message=sig_error or "File signature validation failed.",
                details={"extension": extension},
            )

        category = EXTENSION_TO_CATEGORY.get(extension, FileCategory.OTHER)

        if extension in CANONICAL_MIME_BY_EXTENSION:
            resolved_mime = CANONICAL_MIME_BY_EXTENSION[extension]
        elif normalized_declared_mime:
            resolved_mime = normalized_declared_mime
        else:
            guessed, _ = mimetypes.guess_type(sanitized)
            resolved_mime = guessed or "application/octet-stream"

        warnings: List[str] = list(anomalies)
        if category == FileCategory.OTHER:
            warnings.append("Unknown or missing file extension; classified under 'Other'.")

        sensitivity_level, sensitivity_reasons = self._classify_sensitivity(sanitized, category)

        sha256_digest = hashlib.sha256(content).hexdigest()

        return FileAnalysisResult(
            original_filename=filename,
            sanitized_filename=sanitized,
            file_extension=extension,
            mime_type=resolved_mime,
            declared_mime_type=normalized_declared_mime,
            file_size=file_size,
            file_category=category,
            sensitivity_level=sensitivity_level,
            sensitivity_reasons=sensitivity_reasons,
            upload_timestamp=datetime.now(timezone.utc),
            file_validity=FileValidityDetails(
                is_valid=True,
                signature_checked=sig_checked,
                signature_matched=sig_matched,
                filename_sanitized=(sanitized != filename),
                warnings=warnings,
            ),
            sha256_digest=sha256_digest,
        )

    def execute(self, context: Dict[str, Any] | None = None) -> AgentExecutionResult:
        """Execute file analysis when payload context is supplied, or report active status."""
        if not context or "content" not in context or "filename" not in context:
            return AgentExecutionResult(
                agent_id=self.agent_id,
                implemented=True,
                message="File Analysis Agent is active. Supply 'filename' and 'content' bytes or call POST /api/v1/files/analyze.",
                payload={"supported_categories": list(self.get_supported_types().keys())},
            )

        result = self.analyze(
            filename=str(context["filename"]),
            content=bytes(context["content"]),
            declared_mime_type=context.get("declared_mime_type"),
        )
        return AgentExecutionResult(
            agent_id=self.agent_id,
            implemented=True,
            message="File analysis completed.",
            payload=result.model_dump(mode="json"),
        )
