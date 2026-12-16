"""Security and boundary tests for trustgate.ingestion.archive_validator."""

import hashlib
import io
import stat
import unicodedata
import zipfile

import pytest

from trustgate.ingestion.archive_validator import (
    ArchiveLimits,
    ArchiveValidationError,
    validate_zip_bytes,
)


def _make_zip(
    items: list[tuple[str, bytes]],
    *,
    compression: int = zipfile.ZIP_DEFLATED,
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=compression) as zf:
        for name, content in items:
            zf.writestr(name, content)
    return buf.getvalue()


def _make_zip_with_info(
    name: str,
    content: bytes,
    *,
    external_attr: int = 0,
    flag_bits: int | None = None,
    compress_type: int = zipfile.ZIP_DEFLATED,
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=compress_type) as zf:
        info = zipfile.ZipInfo(name)
        info.external_attr = external_attr
        info.compress_type = compress_type
        zf.writestr(info, content)
    raw = bytearray(buf.getvalue())
    if flag_bits is not None:
        # Set general purpose bit flag in both local and central directory headers
        raw[6] = flag_bits & 0xFF
        raw[7] = (flag_bits >> 8) & 0xFF
        cd_idx = raw.rfind(b"PK\x01\x02")
        raw[cd_idx + 8] = flag_bits & 0xFF
        raw[cd_idx + 9] = (flag_bits >> 8) & 0xFF
    return bytes(raw)


def test_valid_minimal_and_multifile_and_sha256_and_determinism() -> None:
    payload_a = b'{"name": "demo"}\n'
    payload_b = b"# Readme\n"
    z1 = _make_zip([("b.md", payload_b), ("a/package.json", payload_a)])
    z2 = _make_zip([("a/package.json", payload_a), ("b.md", payload_b)])
    r1 = validate_zip_bytes(z1)
    r2 = validate_zip_bytes(z2)
    assert len(r1.entries) == 2
    assert r1.entries[0].path == "a/package.json"
    assert r1.entries[0].detected_type == "json"
    assert r1.entries[0].sha256 == hashlib.sha256(payload_a).hexdigest()
    assert r1.entries[1].path == "b.md"
    assert r1.entries[1].detected_type == "text"
    assert r1.entries == r2.entries


def test_compressed_size_limits() -> None:
    data = _make_zip([("a.txt", b"hello")])
    exact = validate_zip_bytes(data, limits=ArchiveLimits(max_compressed_bytes=len(data)))
    assert exact.compressed_size == len(data)
    with pytest.raises(ArchiveValidationError) as exc:
        validate_zip_bytes(data, limits=ArchiveLimits(max_compressed_bytes=len(data) - 1))
    assert exc.value.code == "ARCHIVE_TOO_LARGE"


def test_entry_count_limits() -> None:
    data = _make_zip([(f"f{i}.txt", b"x") for i in range(3)])
    assert len(validate_zip_bytes(data, limits=ArchiveLimits(max_entries=3)).entries) == 3
    with pytest.raises(ArchiveValidationError) as exc:
        validate_zip_bytes(data, limits=ArchiveLimits(max_entries=2))
    assert exc.value.code == "TOO_MANY_ENTRIES"


def test_file_and_total_expanded_size_and_zip_bomb_limits() -> None:
    big = b"A" * 1024
    data = _make_zip([("big.txt", big)])
    with pytest.raises(ArchiveValidationError) as exc_file:
        validate_zip_bytes(data, limits=ArchiveLimits(max_file_bytes=512))
    assert exc_file.value.code == "FILE_TOO_LARGE"

    two = _make_zip([("1.txt", b"A" * 600), ("2.txt", b"B" * 600)])
    with pytest.raises(ArchiveValidationError) as exc_tot:
        validate_zip_bytes(
            two, limits=ArchiveLimits(max_file_bytes=1000, max_total_expanded_bytes=1000)
        )
    assert exc_tot.value.code == "TOTAL_SIZE_EXCEEDED"

    bomb = _make_zip([("bomb.txt", b"\x00" * (200 * 1024))])
    with pytest.raises(ArchiveValidationError) as exc_ratio:
        validate_zip_bytes(bomb, limits=ArchiveLimits(max_compression_ratio=10))
    assert exc_ratio.value.code == "COMPRESSION_RATIO_EXCEEDED"


@pytest.mark.parametrize(
    ("bad_path", "expected_code"),
    [
        ("../secret.txt", "PATH_TRAVERSAL"),
        ("a/../../secret.txt", "PATH_TRAVERSAL"),
        ("/etc/passwd", "ABSOLUTE_PATH"),
        ("C:\\Windows\\win.ini", "ABSOLUTE_PATH"),
        ("\\\\server\\share\\file.txt", "ABSOLUTE_PATH"),
        ("//server/share/file.txt", "ABSOLUTE_PATH"),
    ],
)
def test_unsafe_paths_rejected(bad_path: str, expected_code: str) -> None:
    data = _make_zip([(bad_path, b"x")])
    with pytest.raises(ArchiveValidationError) as exc:
        validate_zip_bytes(data)
    assert exc.value.code == expected_code


def test_symlink_and_special_files_rejected() -> None:
    sym = _make_zip_with_info("link", b"/etc/passwd", external_attr=(stat.S_IFLNK | 0o777) << 16)
    with pytest.raises(ArchiveValidationError) as exc_sym:
        validate_zip_bytes(sym)
    assert exc_sym.value.code == "SYMLINK_FORBIDDEN"

    fifo = _make_zip_with_info("pipe", b"", external_attr=(stat.S_IFIFO | 0o600) << 16)
    with pytest.raises(ArchiveValidationError) as exc_fifo:
        validate_zip_bytes(fifo)
    assert exc_fifo.value.code == "SPECIAL_FILE_FORBIDDEN"


def test_encrypted_and_unsupported_compression_rejected() -> None:
    enc = _make_zip_with_info("enc.txt", b"secret", flag_bits=0x1)
    with pytest.raises(ArchiveValidationError) as exc_enc:
        validate_zip_bytes(enc)
    assert exc_enc.value.code == "ENCRYPTED_ENTRY"

    bzip = _make_zip([("bz.txt", b"hello")], compression=zipfile.ZIP_BZIP2)
    with pytest.raises(ArchiveValidationError) as exc_cmp:
        validate_zip_bytes(bzip)
    assert exc_cmp.value.code == "UNSUPPORTED_COMPRESSION"


def test_duplicate_case_and_unicode_collisions_rejected() -> None:
    dup = _make_zip([("a.txt", b"1"), ("a.txt", b"2")])
    with pytest.raises(ArchiveValidationError) as exc_dup:
        validate_zip_bytes(dup)
    assert exc_dup.value.code == "DUPLICATE_PATH"

    case_col = _make_zip([("Readme.md", b"1"), ("readme.md", b"2")])
    with pytest.raises(ArchiveValidationError) as exc_case:
        validate_zip_bytes(case_col)
    assert exc_case.value.code == "PATH_COLLISION"

    nfc = unicodedata.normalize("NFC", "caf\u00e9.txt")
    nfd = unicodedata.normalize("NFD", "caf\u00e9.txt")
    uni_col = _make_zip([(nfc, b"1"), (nfd, b"2")])
    with pytest.raises(ArchiveValidationError) as exc_uni:
        validate_zip_bytes(uni_col)
    assert exc_uni.value.code == "PATH_COLLISION"


def test_malformed_truncated_and_crc_failure_rejected() -> None:
    with pytest.raises(ArchiveValidationError) as exc_bad:
        validate_zip_bytes(b"not a zip")
    assert exc_bad.value.code == "MALFORMED_ARCHIVE"

    valid = _make_zip([("a.txt", b"hello world")])
    with pytest.raises(ArchiveValidationError) as exc_trunc:
        validate_zip_bytes(valid[:-10])
    assert exc_trunc.value.code == "MALFORMED_ARCHIVE"

    corrupted = bytearray(_make_zip([("a.txt", b"hello world")], compression=zipfile.ZIP_STORED))
    idx = corrupted.rfind(b"hello world")
    corrupted[idx] ^= 0xFF
    with pytest.raises(ArchiveValidationError) as exc_crc:
        validate_zip_bytes(bytes(corrupted))
    assert exc_crc.value.code == "CORRUPT_ENTRY"


def test_empty_file_nested_dirs_depth_and_path_length() -> None:
    empty = _make_zip([("empty.txt", b""), ("dir/sub/nested.yaml", b"k: v\n")])
    res = validate_zip_bytes(empty)
    assert res.entries[0].path == "dir/sub/nested.yaml"
    assert res.entries[0].detected_type == "yaml"
    assert res.entries[1].path == "empty.txt"
    assert res.entries[1].size_bytes == 0

    deep = _make_zip([("a/b/c/d.txt", b"x")])
    with pytest.raises(ArchiveValidationError) as exc_deep:
        validate_zip_bytes(deep, limits=ArchiveLimits(max_path_depth=3))
    assert exc_deep.value.code == "PATH_TOO_DEEP"

    long_name = _make_zip([("a" * 60 + ".txt", b"x")])
    with pytest.raises(ArchiveValidationError) as exc_len:
        validate_zip_bytes(long_name, limits=ArchiveLimits(max_path_length=50))
    assert exc_len.value.code == "PATH_TOO_LONG"


def test_entry_count_boundary_200_240_500_and_501() -> None:
    for count in (200, 201, 240, 500):
        buf_ok = io.BytesIO()
        with zipfile.ZipFile(buf_ok, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for i in range(count):
                zf.writestr(f"pkg/file_{i}.txt", b"ok")
        res = validate_zip_bytes(buf_ok.getvalue())
        assert res.entry_count == count

    buf_over = io.BytesIO()
    with zipfile.ZipFile(buf_over, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for i in range(501):
            zf.writestr(f"pkg/file_{i}.txt", b"ok")
    with pytest.raises(ArchiveValidationError) as exc_info:
        validate_zip_bytes(buf_over.getvalue())
    assert exc_info.value.code == "TOO_MANY_ENTRIES"
