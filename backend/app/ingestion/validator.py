"""Strict file upload validation: extension, magic bytes, MIME, size, and DOCX zip-bomb guards."""
import hashlib
import io
import os
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path

from backend.app.ingestion.models import IngestionValidationError


@dataclass(frozen=True)
class UploadValidationConfig:
    """Configurable security bounds for untrusted document uploads."""

    max_file_size_bytes: int = 5 * 1024 * 1024  # 5 MiB
    allowed_extensions: frozenset[str] = frozenset({".txt", ".md", ".pdf", ".docx", ".html", ".htm"})
    docx_max_uncompressed_bytes: int = 25 * 1024 * 1024  # 25 MiB
    docx_max_entries: int = 256
    docx_max_compression_ratio: int = 100
    pdf_max_pages: int = 200
    max_extracted_chars: int = 2_000_000


@dataclass(frozen=True)
class ValidatedUpload:
    """Normalized, verified upload artifact ready for parsing."""

    safe_filename: str
    file_extension: str
    content_type: str
    file_size_bytes: int
    file_sha256: str
    payload: bytes


_ALLOWED_MIMES: dict[str, frozenset[str]] = {
    ".txt": frozenset({"text/plain", "application/octet-stream", ""}),
    ".md": frozenset({"text/markdown", "text/x-markdown", "text/plain", "application/octet-stream", ""}),
    ".pdf": frozenset({"application/pdf", "application/octet-stream", ""}),
    ".docx": frozenset(
        {
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/zip",
            "application/octet-stream",
            "",
        }
    ),
    ".html": frozenset({"text/html", "application/xhtml+xml", "text/plain", "application/octet-stream", ""}),
    ".htm": frozenset({"text/html", "application/xhtml+xml", "text/plain", "application/octet-stream", ""}),
}


def sanitize_filename(raw_filename: str) -> str:
    """Strip directory traversal and unsafe characters from an untrusted filename."""
    if not raw_filename or "\x00" in raw_filename or ".." in raw_filename:
        raise IngestionValidationError("UNSAFE_FILENAME", "Invalid or unsafe filename")
    # Strip both POSIX and Windows directory components safely.
    base = raw_filename.replace("\\", "/").split("/")[-1].strip()
    if not base or base in {".", ".."}:
        raise IngestionValidationError("UNSAFE_FILENAME", "Empty filename after sanitization")
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    if len(cleaned) > 128:
        stem, ext = os.path.splitext(cleaned)
        cleaned = f"{stem[:96]}{ext[:16]}"
    return cleaned


def validate_upload(
    raw_filename: str,
    content_type: str | None,
    payload: bytes,
    config: UploadValidationConfig | None = None,
) -> ValidatedUpload:
    """Validate upload filename, extension, MIME, size, magic signature, and archive bounds."""
    cfg = config or UploadValidationConfig()
    safe_name = sanitize_filename(raw_filename)
    ext = Path(safe_name).suffix.lower()
    if ext not in cfg.allowed_extensions:
        raise IngestionValidationError("UNSUPPORTED_FILE_EXTENSION", f"Unsupported file extension: {ext or 'none'}")

    if not payload:
        raise IngestionValidationError("EMPTY_FILE", "Uploaded file is empty")
    if len(payload) > cfg.max_file_size_bytes:
        raise IngestionValidationError("FILE_TOO_LARGE", "Uploaded file exceeds maximum allowed size")

    normalized_mime = (content_type or "").split(";")[0].strip().lower()
    if normalized_mime not in _ALLOWED_MIMES[ext]:
        raise IngestionValidationError("MIME_MISMATCH", "Content-Type does not match declared file extension")

    _validate_magic_and_structure(ext, payload, cfg)

    return ValidatedUpload(
        safe_filename=safe_name,
        file_extension=ext,
        content_type=normalized_mime or "application/octet-stream",
        file_size_bytes=len(payload),
        file_sha256=hashlib.sha256(payload).hexdigest(),
        payload=payload,
    )


def _validate_magic_and_structure(ext: str, payload: bytes, cfg: UploadValidationConfig) -> None:
    if ext == ".pdf":
        if not payload.startswith(b"%PDF-"):
            raise IngestionValidationError("INVALID_FILE_SIGNATURE", "File header does not match %PDF- signature")
        if b"%%EOF" not in payload[-2048:] and b"endobj" not in payload:
            raise IngestionValidationError("MALFORMED_PDF", "Missing PDF structural markers")
        return

    if ext == ".docx":
        if not payload.startswith((b"PK\x03\x04", b"PK\x05\x06")):
            raise IngestionValidationError("INVALID_FILE_SIGNATURE", "DOCX must carry a valid ZIP PK signature")
        try:
            with zipfile.ZipFile(io.BytesIO(payload), "r") as zf:
                infos = zf.infolist()
                if len(infos) > cfg.docx_max_entries:
                    raise IngestionValidationError("DOCX_ARCHIVE_LIMIT", "DOCX contains too many archive entries")
                total_uncompressed = 0
                names: set[str] = set()
                for info in infos:
                    if info.filename.startswith(("/", "\\")) or ".." in info.filename.split("/"):
                        raise IngestionValidationError("DOCX_UNSAFE_ENTRY", "DOCX archive contains unsafe entry path")
                    if info.file_size < 0 or info.compress_size < 0:
                        raise IngestionValidationError("DOCX_MALFORMED", "Invalid DOCX entry size")
                    if info.compress_size > 0 and (info.file_size / info.compress_size) > cfg.docx_max_compression_ratio:
                        raise IngestionValidationError("DOCX_ZIP_BOMB", "DOCX compression ratio exceeds safety threshold")
                    total_uncompressed += info.file_size
                    if total_uncompressed > cfg.docx_max_uncompressed_bytes:
                        raise IngestionValidationError("DOCX_ARCHIVE_LIMIT", "DOCX uncompressed size exceeds limit")
                    lower_name = info.filename.lower()
                    if "vbaproject" in lower_name or lower_name.endswith(".bin") and "vba" in lower_name:
                        raise IngestionValidationError("MACRO_CONTENT_FORBIDDEN", "Embedded DOCX macros are prohibited")
                    names.add(info.filename)
                if "[Content_Types].xml" not in names or "word/document.xml" not in names:
                    raise IngestionValidationError("MALFORMED_DOCX", "Required OOXML document parts missing")
        except zipfile.BadZipFile as exc:
            raise IngestionValidationError("MALFORMED_DOCX", "Corrupted or invalid DOCX archive") from exc
        return

    # Text-based formats (.txt, .md, .html, .htm): reject binary headers & NUL bytes.
    if payload.startswith((b"%PDF-", b"PK\x03\x04", b"MZ", b"\x7fELF", b"\x89PNG")):
        raise IngestionValidationError("INVALID_FILE_SIGNATURE", "Binary payload does not match text extension")
    if b"\x00" in payload:
        raise IngestionValidationError("BINARY_PAYLOAD_REJECTED", "NUL bytes are not permitted in text uploads")
    try:
        decoded = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise IngestionValidationError("INVALID_ENCODING", "Text document must be valid UTF-8") from exc
    if ext in {".html", ".htm"} and "<" not in decoded:
        raise IngestionValidationError("MALFORMED_HTML", "HTML document contains no markup tags")
