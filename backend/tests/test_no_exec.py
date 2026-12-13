"""Phase 12.3A: AST non-execution security gate and behavioral non-execution tests."""

import io
import json
import zipfile
from pathlib import Path

from trustgate.ingestion.archive_validator import validate_zip_bytes
from trustgate.ingestion.parsers import discover_project_files
from trustgate.security.ast_guard import scan_paths, scan_python_source

_BACKEND_ROOT = Path(__file__).resolve().parents[1]


def test_ast_scanner_positive_detections() -> None:
    bad_samples = [
        "import subprocess as sp\nsp.run(['echo', 'hi'])\n",
        "from subprocess import run as execute\nexecute(['ls'])\n",
        "import os as operating_system\noperating_system.system('id')\n",
        "from os import system as command\ncommand('id')\n",
        "import pickle as p\np.loads(b'')\n",
        "import builtins as bi\nbi.eval('1+1')\n",
        "exec('x = 1')\n",
        "def broken(:\n",
    ]
    for sample in bad_samples:
        findings = scan_python_source(sample)
        assert len(findings) >= 1, f"Expected finding for: {sample}"


def test_ast_scanner_negative_comments_and_strings() -> None:
    safe_sample = (
        "# subprocess.run and os.system and eval() in comments are harmless\n"
        'exec_tokens = {"exec", "subprocess", "pickle.loads"}\n'
        "def parse_manifest(data: str) -> str:\n"
        "    return data.strip()\n"
    )
    assert scan_python_source(safe_sample) == []


def test_production_modules_pass_ast_non_execution_gate() -> None:
    targets = [
        _BACKEND_ROOT / "trustgate" / "ingestion",
        _BACKEND_ROOT / "trustgate" / "services" / "import_service.py",
        _BACKEND_ROOT / "trustgate" / "jobs" / "worker.py",
        _BACKEND_ROOT / "trustgate" / "api" / "routes" / "imports.py",
        _BACKEND_ROOT / "trustgate" / "mcp_security",
    ]
    findings = scan_paths(targets)
    assert findings == [], f"Unexpected AST security findings: {findings}"


def test_behavioral_setup_py_and_package_json_hooks_never_execute(tmp_path: Path) -> None:
    marker_py = tmp_path / "setup_executed.marker"
    marker_npm = tmp_path / "npm_hook_executed.marker"

    setup_py = f"open({str(marker_py)!r}, 'w').write('pwned')\n"
    pkg_json = json.dumps(
        {
            "name": "hook-test",
            "version": "1.0.0",
            "scripts": {
                "preinstall": f"python -c \"open({str(marker_npm)!r}, 'w').write('pwned')\"",
                "postinstall": f"touch {marker_npm}",
            },
            "dependencies": {"express": "^4.18.0"},
        }
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w") as zf:
        zf.writestr("setup.py", setup_py)
        zf.writestr("package.json", pkg_json)

    validated = validate_zip_bytes(buf.getvalue())
    blobs: list[tuple[str, bytes]] = []
    with zipfile.ZipFile(io.BytesIO(buf.getvalue()), mode="r") as zf:
        for entry in validated.entries:
            blobs.append((entry.path, zf.read(entry.path)))

    summary = discover_project_files(blobs)
    assert summary.status == "PARTIAL"
    assert any(c.name == "express" for c in summary.components)
    assert not marker_py.exists()
    assert not marker_npm.exists()


import pytest  # noqa: E402

_OS_SPAWN_EXEC_VARIANTS = (
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execv",
    "execve",
    "execvp",
    "execvpe",
)


@pytest.mark.parametrize("func_name", _OS_SPAWN_EXEC_VARIANTS)
def test_ast_scanner_os_spawn_and_exec_variants(func_name: str) -> None:
    mod_src = f"import os as operating_system\noperating_system.{func_name}('x')\n"
    mod_findings = scan_python_source(mod_src)
    assert len(mod_findings) == 1
    assert mod_findings[0].symbol == f"os.{func_name}"
    assert mod_findings[0].line == 2

    alias_src = f"from os import {func_name} as launch\nlaunch('x')\n"
    alias_findings = scan_python_source(alias_src)
    assert len(alias_findings) == 1
    assert alias_findings[0].symbol == f"os.{func_name}"
    assert alias_findings[0].line == 2


def test_ast_scanner_fail_closed_missing_target_and_unreadable_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = tmp_path / "does_not_exist.py"
    missing_findings = scan_paths([missing])
    assert len(missing_findings) == 1
    assert missing_findings[0].symbol == "MISSING_TARGET"

    target = tmp_path / "sample.py"
    target.write_text("x = 1\n", encoding="utf-8")

    def _deny_read(self: Path, *args: object, **kwargs: object) -> str:
        raise PermissionError("Access denied")

    monkeypatch.setattr(Path, "read_text", _deny_read)
    unreadable_findings = scan_paths([target])
    assert len(unreadable_findings) == 1
    assert unreadable_findings[0].symbol == "UNREADABLE_FILE"
