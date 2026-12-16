"""Secure, deterministic ZIP archive validator (static-only, no extraction)."""

import hashlib
import io
import posixpath
import re
import stat
import unicodedata
import zipfile
import zlib

from pydantic import BaseModel, ConfigDict, Field

_CHUNK_SIZE = 65_536
_ALLOWED_COMPRESS_TYPES = frozenset({zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED})
_DRIVE_RE = re.compile(r"^[A-Za-z]:")


class ArchiveValidationError(ValueError):
    """Structured ZIP archive validation failure."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


class ArchiveLimits(BaseModel):
    """Explicit, injectable archive limits.

    Note: max_total_expanded_bytes (100 MiB) and max_compression_ratio (100:1)
    are provisional pending joint approval by Vishwas and Dheeraj.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    max_compressed_bytes: int = Field(default=25 * 1024 * 1024, ge=1)
    # 500 entries bounds central-directory metadata while accommodating real multi-module repos.
    max_entries: int = Field(default=500, ge=1)
    max_file_bytes: int = Field(default=2 * 1024 * 1024, ge=1)
    max_total_expanded_bytes: int = Field(default=100 * 1024 * 1024, ge=1)
    max_compression_ratio: int = Field(default=100, ge=1)
    max_path_length: int = Field(default=512, ge=1)
    max_path_depth: int = Field(default=16, ge=1)


class ArchiveFileEntry(BaseModel):
    """Metadata for an accepted regular file in the archive."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str
    detected_type: str
    size_bytes: int
    sha256: str
    compress_type: int
    compressed_size: int


class ArchiveValidationResult(BaseModel):
    """Deterministic validated archive inventory."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    archive_sha256: str
    compressed_size: int
    total_expanded_bytes: int
    entry_count: int
    entries: tuple[ArchiveFileEntry, ...]


def _detect_file_type(path: str) -> str:
    lower = path.lower()
    if lower.endswith(".json"):
        return "json"
    if lower.endswith(".toml"):
        return "toml"
    if lower.endswith((".yaml", ".yml")):
        return "yaml"
    if lower.endswith((".txt", ".md", ".lock")):
        return "text"
    return "unknown"


def _normalize_and_validate_path(raw_name: str, *, limits: ArchiveLimits, is_dir: bool) -> str:
    if not raw_name or "\x00" in raw_name or any(ord(c) < 32 for c in raw_name):
        raise ArchiveValidationError("UNSAFE_PATH", "Archive entry contains unsafe characters.")
    if raw_name.startswith(("/", "\\")) or raw_name.startswith("//") or _DRIVE_RE.match(raw_name):
        raise ArchiveValidationError(
            "ABSOLUTE_PATH", "Absolute, drive, or UNC paths are forbidden."
        )
    if "\\" in raw_name:
        raise ArchiveValidationError("UNSAFE_PATH", "Backslashes are forbidden in archive paths.")

    trimmed = raw_name.rstrip("/") if is_dir else raw_name
    if not trimmed:
        raise ArchiveValidationError("UNSAFE_PATH", "Empty archive entry path.")
    if len(trimmed) > limits.max_path_length:
        raise ArchiveValidationError("PATH_TOO_LONG", "Archive entry path exceeds maximum length.")

    parts = trimmed.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ArchiveValidationError("PATH_TRAVERSAL", "Path traversal or empty segment detected.")
    if len(parts) > limits.max_path_depth:
        raise ArchiveValidationError(
            "PATH_TOO_DEEP", "Archive entry exceeds maximum nesting depth."
        )

    norm = posixpath.normpath(trimmed)
    if norm.startswith(("/", "..")) or norm == ".":
        raise ArchiveValidationError("PATH_TRAVERSAL", "Normalized path escapes archive root.")
    return norm


def _check_entry_mode(info: zipfile.ZipInfo) -> None:
    unix_mode = (info.external_attr >> 16) & 0xFFFF
    if unix_mode == 0:
        return
    if stat.S_ISLNK(unix_mode):
        raise ArchiveValidationError("SYMLINK_FORBIDDEN", "Symlink entries are forbidden.")
    if (
        stat.S_ISCHR(unix_mode)
        or stat.S_ISBLK(unix_mode)
        or stat.S_ISFIFO(unix_mode)
        or stat.S_ISSOCK(unix_mode)
    ):
        raise ArchiveValidationError(
            "SPECIAL_FILE_FORBIDDEN", "Special file entries are forbidden."
        )


def validate_zip_bytes(
    data: bytes,
    *,
    limits: ArchiveLimits | None = None,
) -> ArchiveValidationResult:
    """Validate a ZIP archive in memory without extracting to disk."""
    cfg = limits or ArchiveLimits()
    compressed_size = len(data)
    if compressed_size > cfg.max_compressed_bytes:
        raise ArchiveValidationError(
            "ARCHIVE_TOO_LARGE", "Compressed archive exceeds maximum allowed size."
        )

    archive_sha256 = hashlib.sha256(data).hexdigest()

    try:
        zf = zipfile.ZipFile(io.BytesIO(data), mode="r")
    except (zipfile.BadZipFile, OSError, EOFError) as exc:
        raise ArchiveValidationError(
            "MALFORMED_ARCHIVE", "Invalid or corrupted ZIP archive."
        ) from exc

    entries: list[ArchiveFileEntry] = []
    seen_exact: set[str] = set()
    seen_fold: set[str] = set()
    total_expanded = 0

    with zf:
        infos = zf.infolist()
        if len(infos) > cfg.max_entries:
            raise ArchiveValidationError(
                "TOO_MANY_ENTRIES", "Archive entry count exceeds maximum allowed."
            )

        for info in infos:
            if info.flag_bits & 0x1:
                raise ArchiveValidationError(
                    "ENCRYPTED_ENTRY", "Encrypted archive entries are forbidden."
                )
            _check_entry_mode(info)

            is_dir = info.is_dir()
            norm_path = _normalize_and_validate_path(info.filename, limits=cfg, is_dir=is_dir)
            if is_dir:
                continue

            if info.compress_type not in _ALLOWED_COMPRESS_TYPES:
                raise ArchiveValidationError(
                    "UNSUPPORTED_COMPRESSION", "Unsupported ZIP compression method."
                )

            folded = unicodedata.normalize("NFC", norm_path).casefold()
            if norm_path in seen_exact:
                raise ArchiveValidationError("DUPLICATE_PATH", "Duplicate archive entry path.")
            if folded in seen_fold:
                raise ArchiveValidationError(
                    "PATH_COLLISION", "Case or Unicode normalization path collision."
                )
            seen_exact.add(norm_path)
            seen_fold.add(folded)

            hasher = hashlib.sha256()
            file_bytes = 0
            try:
                with zf.open(info, mode="r") as member:
                    while True:
                        chunk = member.read(_CHUNK_SIZE)
                        if not chunk:
                            break
                        file_bytes += len(chunk)
                        total_expanded += len(chunk)
                        if file_bytes > cfg.max_file_bytes:
                            raise ArchiveValidationError(
                                "FILE_TOO_LARGE",
                                "Expanded file exceeds maximum allowed size.",
                            )
                        if total_expanded > cfg.max_total_expanded_bytes:
                            raise ArchiveValidationError(
                                "TOTAL_SIZE_EXCEEDED",
                                "Total expanded archive size exceeds maximum allowed.",
                            )
                        hasher.update(chunk)
            except ArchiveValidationError:
                raise
            except (zipfile.BadZipFile, zlib.error, RuntimeError, EOFError) as exc:
                raise ArchiveValidationError(
                    "CORRUPT_ENTRY", "Archive entry failed CRC or decompression."
                ) from exc

            if info.compress_size > 0:
                if file_bytes > info.compress_size * cfg.max_compression_ratio:
                    raise ArchiveValidationError(
                        "COMPRESSION_RATIO_EXCEEDED",
                        "Archive entry exceeds maximum compression ratio.",
                    )
            elif file_bytes > 0:
                raise ArchiveValidationError(
                    "COMPRESSION_RATIO_EXCEEDED",
                    "Archive entry has zero compressed size with non-zero output.",
                )

            entries.append(
                ArchiveFileEntry(
                    path=norm_path,
                    detected_type=_detect_file_type(norm_path),
                    size_bytes=file_bytes,
                    sha256=hasher.hexdigest(),
                    compress_type=info.compress_type,
                    compressed_size=info.compress_size,
                )
            )

    entries.sort(key=lambda e: e.path)
    return ArchiveValidationResult(
        archive_sha256=archive_sha256,
        compressed_size=compressed_size,
        total_expanded_bytes=total_expanded,
        entry_count=len(infos),
        entries=tuple(entries),
    )
