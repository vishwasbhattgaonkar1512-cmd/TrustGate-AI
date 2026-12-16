"""Deterministic, static-only ingestion parsers for npm, Python, SBOM, and MCP."""

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from typing import Literal

from pydantic import BaseModel, ConfigDict

from trustgate.core.identity import ComponentType, normalize_source
from trustgate.mcp_security.config_parser import parse_mcp_config
from trustgate.mcp_security.manifest_parser import parse_mcp_manifest

PARSER_VERSION = "1.0.0"
MAX_PARSE_BYTES = 2 * 1024 * 1024
MAX_XML_DEPTH = 32
MAX_XML_ELEMENTS = 10_000

_REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[([^\]]+)\])?\s*([^;#\s][^;#]*)?(?:;\s*([^#]+))?"
)


class DetectedFile(BaseModel):
    """Metadata for a single inspected project file."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str
    format: str
    ecosystem: str
    parser_version: str = PARSER_VERSION
    status: Literal["PARSED", "FAILED", "UNSUPPORTED"]
    warnings: tuple[str, ...] = ()


class ParsedComponentCandidate(BaseModel):
    """Discovered component declaration or lockfile resolution."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    component_type: ComponentType | None = None
    name: str
    canonical_source: str | None = None
    display_identity: str
    declared_version: str | None = None
    resolved_version: str | None = None
    purl: str | None = None
    source_file: str
    dependency_group: str = "default"
    provenance: str


class DependencyRelationshipCandidate(BaseModel):
    """Discovered dependency edge between components."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    parent_identity: str
    child_identity: str
    relationship_type: str
    scope: str = "default"
    source_file: str
    resolution_status: Literal["RESOLVED", "DECLARED"]


class ImportDiscoverySummary(BaseModel):
    """Deterministic project-level discovery summary."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    detected_ecosystems: tuple[str, ...]
    supported_files: tuple[DetectedFile, ...]
    unsupported_files: tuple[DetectedFile, ...]
    parsed_files: tuple[str, ...]
    failed_files: tuple[str, ...]
    components: tuple[ParsedComponentCandidate, ...]
    relationships: tuple[DependencyRelationshipCandidate, ...]
    warnings: tuple[str, ...]
    status: Literal["COMPLETE", "PARTIAL", "FAILED"]


_BINARY_EXTENSIONS: tuple[str, ...] = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".pdf",
    ".docx",
    ".xlsx",
    ".pptx",
    ".zip",
    ".tar",
    ".gz",
    ".whl",
    ".so",
    ".dll",
    ".exe",
    ".bin",
    ".pyc",
)


def _is_binary_file(base: str, raw: bytes) -> bool:
    return base.endswith(_BINARY_EXTENSIONS) or b"\x00" in raw[:8192]


def _decode_utf8(raw: bytes) -> str:
    if len(raw) > MAX_PARSE_BYTES:
        raise ValueError("File exceeds maximum parse byte limit.")
    return raw.decode("utf-8")


def _safe_norm(name: str, ctype: ComponentType) -> tuple[str | None, str]:
    try:
        norm, disp = normalize_source(name, ctype)
        return norm, disp
    except Exception:
        return None, name


def _parse_package_json(
    path: str, text: str
) -> tuple[list[ParsedComponentCandidate], list[DependencyRelationshipCandidate], list[str]]:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("package.json root must be a JSON object.")
    comps: list[ParsedComponentCandidate] = []
    rels: list[DependencyRelationshipCandidate] = []
    warnings: list[str] = []
    root_name = str(data.get("name") or path)
    root_ver = data.get("version")
    if data.get("name"):
        norm, disp = _safe_norm(root_name, ComponentType.NPM_PACKAGE)
        comps.append(
            ParsedComponentCandidate(
                component_type=ComponentType.NPM_PACKAGE,
                name=root_name,
                canonical_source=norm,
                display_identity=disp,
                declared_version=str(root_ver) if root_ver is not None else None,
                source_file=path,
                dependency_group="root",
                provenance="npm:package.json",
            )
        )
    sections = (
        ("dependencies", "default"),
        ("devDependencies", "dev"),
        ("optionalDependencies", "optional"),
        ("peerDependencies", "peer"),
    )
    seen: set[tuple[str, str]] = set()
    for sec, group in sections:
        block = data.get(sec)
        if block is None:
            continue
        if not isinstance(block, dict):
            warnings.append(f"{path}: {sec} is not an object.")
            continue
        for pkg, spec in sorted(block.items()):
            if (pkg, group) in seen:
                warnings.append(f"{path}: duplicate declaration {pkg} in {group}.")
                continue
            seen.add((pkg, group))
            norm, disp = _safe_norm(pkg, ComponentType.NPM_PACKAGE)
            comps.append(
                ParsedComponentCandidate(
                    component_type=ComponentType.NPM_PACKAGE,
                    name=pkg,
                    canonical_source=norm,
                    display_identity=disp,
                    declared_version=str(spec),
                    source_file=path,
                    dependency_group=group,
                    provenance="npm:package.json",
                )
            )
            rels.append(
                DependencyRelationshipCandidate(
                    parent_identity=root_name,
                    child_identity=pkg,
                    relationship_type="depends_on",
                    scope=group,
                    source_file=path,
                    resolution_status="DECLARED",
                )
            )
    return comps, rels, warnings


def _parse_package_lock(
    path: str, text: str
) -> tuple[list[ParsedComponentCandidate], list[DependencyRelationshipCandidate], list[str]]:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("package-lock.json root must be a JSON object.")
    lock_ver = data.get("lockfileVersion")
    if lock_ver not in (1, 2, 3):
        raise ValueError(f"Unsupported package-lock.json lockfileVersion: {lock_ver}")
    comps: list[ParsedComponentCandidate] = []
    rels: list[DependencyRelationshipCandidate] = []
    warnings: list[str] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_path, meta in sorted(packages.items()):
            if not pkg_path or not isinstance(meta, dict):
                continue
            name = meta.get("name") or pkg_path.split("node_modules/")[-1]
            ver = meta.get("version")
            norm, disp = _safe_norm(name, ComponentType.NPM_PACKAGE)
            comps.append(
                ParsedComponentCandidate(
                    component_type=ComponentType.NPM_PACKAGE,
                    name=name,
                    canonical_source=norm,
                    display_identity=disp,
                    resolved_version=str(ver) if ver is not None else None,
                    source_file=path,
                    dependency_group="dev" if meta.get("dev") else "default",
                    provenance=f"npm:package-lock:v{lock_ver}",
                )
            )
    elif isinstance(data.get("dependencies"), dict):
        for name, meta in sorted(data["dependencies"].items()):
            if not isinstance(meta, dict):
                continue
            ver = meta.get("version")
            norm, disp = _safe_norm(name, ComponentType.NPM_PACKAGE)
            comps.append(
                ParsedComponentCandidate(
                    component_type=ComponentType.NPM_PACKAGE,
                    name=name,
                    canonical_source=norm,
                    display_identity=disp,
                    resolved_version=str(ver) if ver is not None else None,
                    source_file=path,
                    dependency_group="dev" if meta.get("dev") else "default",
                    provenance=f"npm:package-lock:v{lock_ver}",
                )
            )
    return comps, rels, warnings


def _parse_requirements_txt(
    path: str, text: str
) -> tuple[list[ParsedComponentCandidate], list[str]]:
    comps: list[ParsedComponentCandidate] = []
    warnings: list[str] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(
            ("-e ", "--editable", "-r ", "--requirement", "git+", "http://", "https://")
        ):
            warnings.append(f"{path}:{lineno}: unsupported requirement syntax.")
            continue
        m = _REQ_LINE_RE.match(line)
        if not m:
            warnings.append(f"{path}:{lineno}: unparsed requirement line.")
            continue
        name = m.group(1)
        spec = (m.group(3) or "").strip() or None
        norm, disp = _safe_norm(name, ComponentType.PYPI_PACKAGE)
        comps.append(
            ParsedComponentCandidate(
                component_type=ComponentType.PYPI_PACKAGE,
                name=name,
                canonical_source=norm,
                display_identity=disp,
                declared_version=spec,
                source_file=path,
                dependency_group="default",
                provenance="python:requirements.txt",
            )
        )
    return comps, warnings


def _parse_pyproject_toml(path: str, text: str) -> tuple[list[ParsedComponentCandidate], list[str]]:
    data = tomllib.loads(text)
    comps: list[ParsedComponentCandidate] = []
    warnings: list[str] = []
    proj = data.get("project")
    if isinstance(proj, dict):
        for req in proj.get("dependencies") or []:
            c, w = _parse_requirements_txt(path, str(req))
            comps.extend(c)
            warnings.extend(w)
        opt = proj.get("optional-dependencies") or {}
        if isinstance(opt, dict):
            for grp, items in sorted(opt.items()):
                for req in items or []:
                    c, w = _parse_requirements_txt(path, str(req))
                    for item in c:
                        comps.append(item.model_copy(update={"dependency_group": grp}))
                    warnings.extend(w)
    return comps, warnings


def _parse_python_lock(
    path: str, text: str, fmt: str
) -> tuple[list[ParsedComponentCandidate], list[str]]:
    comps: list[ParsedComponentCandidate] = []
    warnings: list[str] = []
    if fmt == "pipfile.lock":
        data = json.loads(text)
        for grp in ("default", "develop"):
            sec = data.get(grp) or {}
            if isinstance(sec, dict):
                for name, meta in sorted(sec.items()):
                    ver = (
                        str(meta.get("version", "")).lstrip("=") if isinstance(meta, dict) else None
                    )
                    norm, disp = _safe_norm(name, ComponentType.PYPI_PACKAGE)
                    comps.append(
                        ParsedComponentCandidate(
                            component_type=ComponentType.PYPI_PACKAGE,
                            name=name,
                            canonical_source=norm,
                            display_identity=disp,
                            resolved_version=ver or None,
                            source_file=path,
                            dependency_group="dev" if grp == "develop" else "default",
                            provenance="python:Pipfile.lock",
                        )
                    )
        return comps, warnings

    data = tomllib.loads(text)
    for pkg in data.get("package") or []:
        if not isinstance(pkg, dict) or not pkg.get("name"):
            continue
        name = str(pkg["name"])
        ver = pkg.get("version")
        norm, disp = _safe_norm(name, ComponentType.PYPI_PACKAGE)
        comps.append(
            ParsedComponentCandidate(
                component_type=ComponentType.PYPI_PACKAGE,
                name=name,
                canonical_source=norm,
                display_identity=disp,
                resolved_version=str(ver) if ver is not None else None,
                source_file=path,
                dependency_group=str(pkg.get("category") or "default"),
                provenance=f"python:{fmt}",
            )
        )
    return comps, warnings


def _parse_cyclonedx_json(
    path: str, text: str
) -> tuple[list[ParsedComponentCandidate], list[DependencyRelationshipCandidate], list[str]]:
    data = json.loads(text)
    if data.get("bomFormat") != "CycloneDX" or not data.get("specVersion"):
        raise ValueError("Invalid CycloneDX JSON header.")
    comps: list[ParsedComponentCandidate] = []
    rels: list[DependencyRelationshipCandidate] = []
    refs: set[str] = set()
    for c in data.get("components") or []:
        if not isinstance(c, dict) or not c.get("name"):
            continue
        ref = str(c.get("bom-ref") or c["name"])
        if ref in refs:
            raise ValueError(f"Duplicate CycloneDX bom-ref: {ref}")
        refs.add(ref)
        comps.append(
            ParsedComponentCandidate(
                name=str(c["name"]),
                display_identity=str(c["name"]),
                resolved_version=str(c["version"]) if c.get("version") else None,
                purl=str(c["purl"]) if c.get("purl") else None,
                source_file=path,
                provenance=f"sbom:cyclonedx:{data['specVersion']}",
            )
        )
    for dep in data.get("dependencies") or []:
        if not isinstance(dep, dict) or not dep.get("ref"):
            continue
        parent = str(dep["ref"])
        for child in dep.get("dependsOn") or []:
            if str(child) not in refs and parent not in refs:
                raise ValueError("Invalid CycloneDX dependency reference.")
            rels.append(
                DependencyRelationshipCandidate(
                    parent_identity=parent,
                    child_identity=str(child),
                    relationship_type="depends_on",
                    source_file=path,
                    resolution_status="RESOLVED",
                )
            )
    return comps, rels, []


def _parse_cyclonedx_xml(
    path: str, text: str
) -> tuple[list[ParsedComponentCandidate], list[DependencyRelationshipCandidate], list[str]]:
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise ValueError("Unsafe DTD or ENTITY declaration in XML.")
    root = ET.fromstring(text)
    if "bom" not in root.tag.lower():
        raise ValueError("Invalid CycloneDX XML root element.")
    count = 0

    def _walk(elem: ET.Element, depth: int) -> None:
        nonlocal count
        if depth > MAX_XML_DEPTH:
            raise ValueError("XML exceeds maximum depth.")
        count += 1
        if count > MAX_XML_ELEMENTS:
            raise ValueError("XML exceeds maximum element count.")
        for child in elem:
            _walk(child, depth + 1)

    _walk(root, 1)
    comps: list[ParsedComponentCandidate] = []
    for elem in root.iter():
        if elem.tag.endswith("component"):
            name_el = next((c for c in elem if c.tag.endswith("name")), None)
            ver_el = next((c for c in elem if c.tag.endswith("version")), None)
            purl_el = next((c for c in elem if c.tag.endswith("purl")), None)
            if name_el is not None and name_el.text:
                comps.append(
                    ParsedComponentCandidate(
                        name=name_el.text.strip(),
                        display_identity=name_el.text.strip(),
                        resolved_version=ver_el.text.strip()
                        if ver_el is not None and ver_el.text
                        else None,
                        purl=purl_el.text.strip() if purl_el is not None and purl_el.text else None,
                        source_file=path,
                        provenance="sbom:cyclonedx-xml",
                    )
                )
    return comps, [], []


def _parse_spdx_json(
    path: str, text: str
) -> tuple[list[ParsedComponentCandidate], list[DependencyRelationshipCandidate], list[str]]:
    data = json.loads(text)
    if not data.get("spdxVersion"):
        raise ValueError("Invalid SPDX JSON: missing spdxVersion.")
    comps: list[ParsedComponentCandidate] = []
    ids: set[str] = set()
    for p in data.get("packages") or []:
        if not isinstance(p, dict) or not p.get("name"):
            continue
        spdx_id = str(p.get("SPDXID") or p["name"])
        if spdx_id in ids:
            raise ValueError(f"Duplicate SPDXID: {spdx_id}")
        ids.add(spdx_id)
        comps.append(
            ParsedComponentCandidate(
                name=str(p["name"]),
                display_identity=str(p["name"]),
                resolved_version=str(p["versionInfo"]) if p.get("versionInfo") else None,
                source_file=path,
                provenance=f"sbom:{data['spdxVersion']}",
            )
        )
    rels: list[DependencyRelationshipCandidate] = []
    for r in data.get("relationships") or []:
        if not isinstance(r, dict):
            continue
        rels.append(
            DependencyRelationshipCandidate(
                parent_identity=str(r.get("spdxElementId", "")),
                child_identity=str(r.get("relatedSpdxElement", "")),
                relationship_type=str(r.get("relationshipType", "DEPENDS_ON")),
                source_file=path,
                resolution_status="RESOLVED",
            )
        )
    return comps, rels, []


def _parse_spdx_tv(path: str, text: str) -> tuple[list[ParsedComponentCandidate], list[str]]:
    if "SPDXVersion:" not in text:
        raise ValueError("Invalid SPDX tag/value: missing SPDXVersion.")
    comps: list[ParsedComponentCandidate] = []
    cur_name: str | None = None
    cur_ver: str | None = None
    for line in text.splitlines():
        if line.startswith("PackageName:"):
            if cur_name:
                comps.append(
                    ParsedComponentCandidate(
                        name=cur_name,
                        display_identity=cur_name,
                        resolved_version=cur_ver,
                        source_file=path,
                        provenance="sbom:spdx-tv",
                    )
                )
            cur_name = line.split(":", 1)[1].strip()
            cur_ver = None
        elif line.startswith("PackageVersion:"):
            cur_ver = line.split(":", 1)[1].strip()
    if cur_name:
        comps.append(
            ParsedComponentCandidate(
                name=cur_name,
                display_identity=cur_name,
                resolved_version=cur_ver,
                source_file=path,
                provenance="sbom:spdx-tv",
            )
        )
    return comps, []


def discover_project_files(files: list[tuple[str, bytes]]) -> ImportDiscoverySummary:
    """Statically detect and parse validated project files deterministically."""
    supported: list[DetectedFile] = []
    unsupported: list[DetectedFile] = []
    parsed_files: list[str] = []
    failed_files: list[str] = []
    components: list[ParsedComponentCandidate] = []
    relationships: list[DependencyRelationshipCandidate] = []
    warnings: list[str] = []
    ecosystems: set[str] = set()

    for path, raw in sorted(files, key=lambda x: x[0]):
        base = path.rsplit("/", 1)[-1].lower()
        if _is_binary_file(base, raw):
            unsupported.append(
                DetectedFile(
                    path=path,
                    format="binary",
                    ecosystem="unknown",
                    status="UNSUPPORTED",
                    warnings=("Binary format is not supported by static manifest parsing.",),
                )
            )
            continue
        try:
            text = _decode_utf8(raw)
        except Exception as exc:
            failed_files.append(path)
            supported.append(
                DetectedFile(
                    path=path,
                    format="unknown",
                    ecosystem="unknown",
                    status="FAILED",
                    warnings=(str(exc),),
                )
            )
            continue

        try:
            if base == "package.json":
                ecosystems.add("npm")
                c, r, w = _parse_package_json(path, text)
                components.extend(c)
                relationships.extend(r)
                warnings.extend(w)
                parsed_files.append(path)
                supported.append(
                    DetectedFile(
                        path=path,
                        format="package.json",
                        ecosystem="npm",
                        status="PARSED",
                        warnings=tuple(w),
                    )
                )
            elif base == "package-lock.json":
                ecosystems.add("npm")
                c, r, w = _parse_package_lock(path, text)
                components.extend(c)
                relationships.extend(r)
                warnings.extend(w)
                parsed_files.append(path)
                supported.append(
                    DetectedFile(
                        path=path,
                        format="package-lock.json",
                        ecosystem="npm",
                        status="PARSED",
                        warnings=tuple(w),
                    )
                )
            elif base == "pyproject.toml":
                ecosystems.add("python")
                c, w = _parse_pyproject_toml(path, text)
                components.extend(c)
                warnings.extend(w)
                parsed_files.append(path)
                supported.append(
                    DetectedFile(
                        path=path,
                        format="pyproject.toml",
                        ecosystem="python",
                        status="PARSED",
                        warnings=tuple(w),
                    )
                )
            elif base == "requirements.txt":
                ecosystems.add("python")
                c, w = _parse_requirements_txt(path, text)
                components.extend(c)
                warnings.extend(w)
                parsed_files.append(path)
                supported.append(
                    DetectedFile(
                        path=path,
                        format="requirements.txt",
                        ecosystem="python",
                        status="PARSED",
                        warnings=tuple(w),
                    )
                )
            elif base in ("poetry.lock", "uv.lock", "pipfile.lock"):
                ecosystems.add("python")
                c, w = _parse_python_lock(path, text, base)
                components.extend(c)
                warnings.extend(w)
                parsed_files.append(path)
                supported.append(
                    DetectedFile(
                        path=path,
                        format=base,
                        ecosystem="python",
                        status="PARSED",
                        warnings=tuple(w),
                    )
                )
            elif base.endswith(".json"):
                obj = json.loads(text)
                if isinstance(obj, dict) and "bomFormat" in obj:
                    ecosystems.add("sbom")
                    c, r, w = _parse_cyclonedx_json(path, text)
                    components.extend(c)
                    relationships.extend(r)
                    parsed_files.append(path)
                    supported.append(
                        DetectedFile(
                            path=path, format="cyclonedx-json", ecosystem="sbom", status="PARSED"
                        )
                    )
                elif isinstance(obj, dict) and "spdxVersion" in obj:
                    ecosystems.add("sbom")
                    c, r, w = _parse_spdx_json(path, text)
                    components.extend(c)
                    relationships.extend(r)
                    parsed_files.append(path)
                    supported.append(
                        DetectedFile(
                            path=path, format="spdx-json", ecosystem="sbom", status="PARSED"
                        )
                    )
                elif isinstance(obj, dict) and "mcpServers" in obj:
                    ecosystems.add("mcp")
                    cfg = parse_mcp_config(obj, tenant_id="ingestion")
                    for srv in cfg.servers:
                        components.append(
                            ParsedComponentCandidate(
                                component_type=ComponentType.MCP_SERVER,
                                name=srv.server_name,
                                display_identity=srv.server_name,
                                source_file=path,
                                provenance="mcp:config",
                            )
                        )
                    parsed_files.append(path)
                    supported.append(
                        DetectedFile(
                            path=path, format="mcp-config", ecosystem="mcp", status="PARSED"
                        )
                    )
                elif isinstance(obj, dict) and ("tools" in obj or "result" in obj):
                    ecosystems.add("mcp")
                    man = parse_mcp_manifest(obj)
                    components.append(
                        ParsedComponentCandidate(
                            component_type=ComponentType.MCP_SERVER,
                            name=path,
                            display_identity=f"{path} ({len(man.tools)} tools)",
                            source_file=path,
                            provenance="mcp:tools-manifest",
                        )
                    )
                    parsed_files.append(path)
                    supported.append(
                        DetectedFile(
                            path=path, format="mcp-manifest", ecosystem="mcp", status="PARSED"
                        )
                    )
                else:
                    unsupported.append(
                        DetectedFile(
                            path=path,
                            format="unknown-json",
                            ecosystem="unknown",
                            status="UNSUPPORTED",
                        )
                    )
            elif base.endswith(".xml") and "cyclonedx" in text.lower():
                ecosystems.add("sbom")
                c, r, w = _parse_cyclonedx_xml(path, text)
                components.extend(c)
                parsed_files.append(path)
                supported.append(
                    DetectedFile(
                        path=path, format="cyclonedx-xml", ecosystem="sbom", status="PARSED"
                    )
                )
            elif base.endswith(".spdx") or "SPDXVersion:" in text:
                ecosystems.add("sbom")
                c, w = _parse_spdx_tv(path, text)
                components.extend(c)
                parsed_files.append(path)
                supported.append(
                    DetectedFile(path=path, format="spdx-tv", ecosystem="sbom", status="PARSED")
                )
            else:
                unsupported.append(
                    DetectedFile(
                        path=path, format="unknown", ecosystem="unknown", status="UNSUPPORTED"
                    )
                )
        except Exception as exc:
            failed_files.append(path)
            supported.append(
                DetectedFile(
                    path=path,
                    format=base,
                    ecosystem="unknown",
                    status="FAILED",
                    warnings=(f"{type(exc).__name__}: {exc}",),
                )
            )

    if not parsed_files and (failed_files or unsupported):
        overall: Literal["COMPLETE", "PARTIAL", "FAILED"] = "FAILED"
    elif failed_files or unsupported:
        overall = "PARTIAL"
    else:
        overall = "COMPLETE"

    return ImportDiscoverySummary(
        detected_ecosystems=tuple(sorted(ecosystems)),
        supported_files=tuple(supported),
        unsupported_files=tuple(unsupported),
        parsed_files=tuple(parsed_files),
        failed_files=tuple(failed_files),
        components=tuple(components),
        relationships=tuple(relationships),
        warnings=tuple(warnings),
        status=overall,
    )
