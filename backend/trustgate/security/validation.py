"""Safe static ZIP archive metadata validation (no extraction or execution)."""

import io
import posixpath
import stat
import zipfile
from dataclasses import dataclass

MAX_ARCHIVE_BYTES = 10_485_760  # 10 MiB
MAX_EXPANDED_BYTES = 52_428_800  # 50 MiB
MAX_ARCHIVE_FILES = 1000
MAX_COMPRESSION_RATIO = 100.0


class ArchiveValidationError(ValueError):
    """Raised when an uploaded ZIP archive fails security or resource checks."""


@dataclass(frozen=True)
class ValidatedArchive:
    """Metadata summary of a validated, unextracted ZIP archive."""

    file_count: int
    compressed_bytes: int
    expanded_bytes: int
    entries: tuple[str, ...]


def _normalize_zip_entry(raw_name: str) -> str:
    if not raw_name or "\x00" in raw_name:
        raise ArchiveValidationError("Archive entry name is empty or contains NUL.")
    if "\\" in raw_name or raw_name.startswith("//"):
        raise ArchiveValidationError("Windows backslash or UNC paths are forbidden.")
    if raw_name.startswith("/") or (len(raw_name) >= 2 and raw_name[1] == ":"):
        raise ArchiveValidationError("Absolute paths are forbidden in archive.")
    normalized = posixpath.normpath(raw_name)
    if normalized == ".." or normalized.startswith("../") or "/../" in normalized:
        raise ArchiveValidationError("Path traversal ('..') is forbidden in archive.")
    return normalized


def validate_zip_archive(
    raw_bytes: bytes,
    *,
    max_archive_bytes: int = MAX_ARCHIVE_BYTES,
    max_expanded_bytes: int = MAX_EXPANDED_BYTES,
    max_files: int = MAX_ARCHIVE_FILES,
    max_ratio: float = MAX_COMPRESSION_RATIO,
) -> ValidatedArchive:
    """Validate ZIP archive metadata without extracting or executing any entry."""
    if len(raw_bytes) > max_archive_bytes:
        raise ArchiveValidationError("Archive exceeds maximum compressed size.")

    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes), mode="r")
    except zipfile.BadZipFile as exc:
        raise ArchiveValidationError("Malformed or invalid ZIP archive.") from exc

    with zf:
        infos = zf.infolist()
        if len(infos) > max_files:
            raise ArchiveValidationError("Archive exceeds maximum entry count.")

        seen_paths: set[str] = set()
        total_expanded = 0
        total_compressed = 0
        entries: list[str] = []

        for info in infos:
            mode = (info.external_attr >> 16) & 0o170000
            if stat.S_ISLNK(mode) or (mode != 0 and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode))):
                raise ArchiveValidationError("Symlinks and special file entries are forbidden.")

            if info.is_dir():
                _normalize_zip_entry(info.filename.rstrip("/") or "dir")
                continue

            norm = _normalize_zip_entry(info.filename)
            if norm in seen_paths:
                raise ArchiveValidationError("Duplicate normalized path in archive.")
            seen_paths.add(norm)
            entries.append(norm)

            total_expanded += info.file_size
            total_compressed += info.compress_size
            if total_expanded > max_expanded_bytes:
                raise ArchiveValidationError("Archive exceeds maximum expanded size.")

            if info.compress_size > 0 and (info.file_size / info.compress_size) > max_ratio:
                raise ArchiveValidationError("Archive entry exceeds maximum compression ratio.")

    return ValidatedArchive(
        file_count=len(entries),
        compressed_bytes=len(raw_bytes),
        expanded_bytes=total_expanded,
        entries=tuple(entries),
    )
