"""Durable, restricted archive staging for asynchronous project imports."""

import hashlib
import os
import tempfile
import uuid
from pathlib import Path
from typing import BinaryIO

_CHUNK_SIZE = 65_536
_DEFAULT_MAX_BYTES = 25 * 1024 * 1024


class ArchiveStagingError(ValueError):
    """Raised when staged archive upload exceeds limits or fails I/O."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


def resolve_staging_root(staging_dir: str | None = None) -> Path:
    """Return the server-controlled staging root directory."""
    if staging_dir and staging_dir.strip():
        return Path(staging_dir).resolve()
    return (Path(tempfile.gettempdir()) / "trustgate_imports").resolve()


def _staged_path(tenant_id: uuid.UUID, import_id: uuid.UUID, staging_dir: str | None) -> Path:
    root = resolve_staging_root(staging_dir)
    target = (root / str(tenant_id) / f"{import_id}.zip").resolve()
    if root not in target.parents:
        raise ArchiveStagingError("UNSAFE_PATH", "Invalid staging path.")
    return target


def stage_archive_stream(
    file_obj: BinaryIO,
    *,
    tenant_id: uuid.UUID,
    import_id: uuid.UUID,
    staging_dir: str | None = None,
    max_bytes: int = _DEFAULT_MAX_BYTES,
) -> tuple[Path, str]:
    """Stream an uploaded archive to durable restricted storage and compute SHA-256."""
    target = _staged_path(tenant_id, import_id, staging_dir)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_target = target.with_suffix(".zip.part")
    hasher = hashlib.sha256()
    total = 0
    try:
        with tmp_target.open("wb") as out:
            while True:
                chunk = file_obj.read(_CHUNK_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ArchiveStagingError(
                        "ARCHIVE_TOO_LARGE",
                        "Uploaded archive exceeds maximum compressed size.",
                    )
                hasher.update(chunk)
                out.write(chunk)
        os.replace(tmp_target, target)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        return target, hasher.hexdigest()
    except Exception:
        if tmp_target.exists():
            tmp_target.unlink(missing_ok=True)
        if target.exists():
            target.unlink(missing_ok=True)
        raise


def load_staged_archive(
    *,
    tenant_id: uuid.UUID,
    import_id: uuid.UUID,
    staging_dir: str | None = None,
) -> bytes:
    """Read staged archive bytes for background worker validation."""
    target = _staged_path(tenant_id, import_id, staging_dir)
    if not target.is_file():
        raise ArchiveStagingError("STAGED_ARCHIVE_MISSING", "Staged archive not found.")
    return target.read_bytes()


def cleanup_staged_archive(
    *,
    tenant_id: uuid.UUID,
    import_id: uuid.UUID,
    staging_dir: str | None = None,
) -> None:
    """Remove staged archive file after processing or failure."""
    target = _staged_path(tenant_id, import_id, staging_dir)
    if target.exists():
        target.unlink(missing_ok=True)
