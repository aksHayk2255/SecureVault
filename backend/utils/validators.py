"""Input validation, filename sanitization, and client IP resolution helpers for SecureVault-AI."""

import ipaddress
import re
from pathlib import PurePath
from typing import List, Optional

from starlette.requests import Request

from app.config import get_settings

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MIME_SYNTAX_RE = re.compile(r"^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}/[a-z0-9][a-z0-9!#$&^_.+-]{0,127}$", re.IGNORECASE)

BLOCKED_EXECUTABLE_EXTENSIONS = frozenset({
    "exe", "bat", "cmd", "com", "msi", "msp", "scr", "pif",
    "vbs", "vbe", "ps1", "psm1", "sh", "bash", "zsh", "dll", "so", "dylib",
})

BLOCKED_EXECUTABLE_MIMES = frozenset({
    "application/x-msdownload",
    "application/x-dosexec",
    "application/x-executable",
    "application/x-sharedlib",
    "application/x-sh",
    "application/x-bat",
})


def sanitize_filename(filename: str) -> str:
    """Strip directory traversal components and unsafe characters from a filename."""
    normalized = filename.replace("\\", "/")
    base = PurePath(normalized).name.strip()
    cleaned = _SAFE_FILENAME_RE.sub("_", base).strip("._")
    return cleaned or "unnamed_file"


def extract_extension(filename: str) -> str:
    """Return normalized lowercase extension without leading dot, or empty string."""
    normalized = filename.replace("\\", "/")
    base = PurePath(normalized).name.strip()
    if "." not in base:
        return ""
    suffix = PurePath(base).suffix.lower().lstrip(".")
    return suffix


def is_valid_mime_syntax(mime_type: str) -> bool:
    """Validate that a MIME type conforms to standard `type/subtype` syntax."""
    clean = mime_type.split(";", 1)[0].strip()
    return bool(_MIME_SYNTAX_RE.match(clean))


def inspect_filename_anomalies(filename: str) -> List[str]:
    """Detect path traversal, null bytes, or deceptive double-extension filename patterns."""
    warnings: List[str] = []
    if "\x00" in filename:
        warnings.append("Filename contains null byte.")
    if ".." in filename or "/" in filename or "\\" in filename:
        warnings.append("Filename contained path traversal or directory separators and was sanitized.")

    base = PurePath(filename.replace("\\", "/")).name.strip()
    parts = [part.lower() for part in base.split(".") if part]
    if len(parts) >= 3 and any(ext in BLOCKED_EXECUTABLE_EXTENSIONS for ext in parts[1:]):
        warnings.append("Filename contains an executable extension segment (deceptive double extension).")
    return warnings


def _normalize_ip(candidate: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(candidate.strip()))
    except ValueError:
        return None


def resolve_client_ip(request: Optional[Request]) -> Optional[str]:
    """Resolve client IP strictly from socket peer, trusting X-Forwarded-For only from configured proxies."""
    if request is None:
        return None

    peer_host = request.client.host if request.client else None
    if not peer_host:
        return None

    normalized_peer = _normalize_ip(peer_host)
    trusted_proxies = set(get_settings().trusted_proxy_ips)

    if normalized_peer and normalized_peer in trusted_proxies:
        forwarded_for = request.headers.get("x-forwarded-for", "")
        if forwarded_for:
            hops = [hop.strip() for hop in forwarded_for.split(",") if hop.strip()]
            for hop in reversed(hops):
                parsed_hop = _normalize_ip(hop)
                if parsed_hop and parsed_hop not in trusted_proxies:
                    return parsed_hop

    return normalized_peer or peer_host
