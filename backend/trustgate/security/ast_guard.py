"""AST-based static security gate for untrusted-code non-execution."""

import ast
from collections.abc import Sequence
from pathlib import Path

from pydantic import BaseModel, ConfigDict

_PROHIBITED_MODULES = frozenset({"subprocess", "pickle", "runpy", "pty", "importlib"})
_PROHIBITED_BUILTINS = frozenset({"eval", "exec", "__import__"})
_PROHIBITED_OS_ATTRS = frozenset(
    {
        "system",
        "popen",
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
    }
)


class AstSecurityFinding(BaseModel):
    """Actionable AST security finding."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    file_path: str
    line: int
    symbol: str
    reason: str


def _attr_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _attr_name(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


def scan_python_source(source: str, *, file_path: str = "<string>") -> list[AstSecurityFinding]:
    """Scan Python source code via AST for prohibited execution/deserialization APIs."""
    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError as exc:
        return [
            AstSecurityFinding(
                file_path=file_path,
                line=exc.lineno or 1,
                symbol="SyntaxError",
                reason="Failed closed on unparseable Python syntax.",
            )
        ]

    findings: list[AstSecurityFinding] = []
    mod_aliases: dict[str, str] = {}
    func_aliases: dict[str, str] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                asname = alias.asname or root
                if root in _PROHIBITED_MODULES or root in ("os", "builtins"):
                    mod_aliases[asname] = alias.name
                if root in _PROHIBITED_MODULES:
                    findings.append(
                        AstSecurityFinding(
                            file_path=file_path,
                            line=node.lineno,
                            symbol=alias.name,
                            reason="Prohibited module import.",
                        )
                    )
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            for alias in node.names:
                asname = alias.asname or alias.name
                full = f"{node.module}.{alias.name}"
                if root in _PROHIBITED_MODULES:
                    func_aliases[asname] = full
                    findings.append(
                        AstSecurityFinding(
                            file_path=file_path,
                            line=node.lineno,
                            symbol=full,
                            reason="Prohibited module import.",
                        )
                    )
                elif root == "os" and alias.name in _PROHIBITED_OS_ATTRS:
                    func_aliases[asname] = full
                elif root == "builtins" and alias.name in _PROHIBITED_BUILTINS:
                    func_aliases[asname] = full

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name):
            name = node.func.id
            if name in _PROHIBITED_BUILTINS:
                findings.append(
                    AstSecurityFinding(
                        file_path=file_path,
                        line=node.lineno,
                        symbol=name,
                        reason="Prohibited dynamic execution builtin call.",
                    )
                )
            elif name in func_aliases:
                findings.append(
                    AstSecurityFinding(
                        file_path=file_path,
                        line=node.lineno,
                        symbol=func_aliases[name],
                        reason="Prohibited aliased execution/deserialization call.",
                    )
                )
        elif isinstance(node.func, ast.Attribute):
            dotted = _attr_name(node.func)
            if not dotted:
                continue
            head, tail = dotted.split(".", 1)
            resolved_mod = mod_aliases.get(head, head)
            if resolved_mod in _PROHIBITED_MODULES:
                findings.append(
                    AstSecurityFinding(
                        file_path=file_path,
                        line=node.lineno,
                        symbol=f"{resolved_mod}.{tail}",
                        reason="Prohibited module call.",
                    )
                )
            elif resolved_mod == "os" and tail in _PROHIBITED_OS_ATTRS:
                findings.append(
                    AstSecurityFinding(
                        file_path=file_path,
                        line=node.lineno,
                        symbol=f"os.{tail}",
                        reason="Prohibited OS command execution call.",
                    )
                )
            elif resolved_mod == "builtins" and tail in _PROHIBITED_BUILTINS:
                findings.append(
                    AstSecurityFinding(
                        file_path=file_path,
                        line=node.lineno,
                        symbol=f"builtins.{tail}",
                        reason="Prohibited builtins execution call.",
                    )
                )

    return findings


def scan_paths(targets: Sequence[Path]) -> list[AstSecurityFinding]:
    """Scan all Python files in target files/directories; fail closed if missing."""
    findings: list[AstSecurityFinding] = []
    for target in targets:
        if not target.exists():
            findings.append(
                AstSecurityFinding(
                    file_path=str(target),
                    line=0,
                    symbol="MISSING_TARGET",
                    reason="Required AST scan target is missing.",
                )
            )
            continue
        py_files = sorted(target.rglob("*.py")) if target.is_dir() else [target]
        for py_file in py_files:
            try:
                src = py_file.read_text(encoding="utf-8")
            except OSError as exc:
                findings.append(
                    AstSecurityFinding(
                        file_path=str(py_file),
                        line=0,
                        symbol="UNREADABLE_FILE",
                        reason=f"Failed closed on unreadable file: {exc}",
                    )
                )
                continue
            findings.extend(scan_python_source(src, file_path=str(py_file)))
    return findings
