"""Tests for trustgate.ingestion.parsers (npm, Python, SBOM, MCP, cross-file)."""

import json

from trustgate.core.identity import ComponentType
from trustgate.ingestion.parsers import discover_project_files


def test_npm_manifest_and_lockfile_and_scoped_packages() -> None:
    pkg = {
        "name": "@acme/web",
        "version": "1.0.0",
        "dependencies": {"express": "^4.18.0"},
        "devDependencies": {"vitest": "^1.0.0"},
        "optionalDependencies": {"fsevents": "^2.3.0"},
        "peerDependencies": {"react": ">=18"},
    }
    lock = {
        "name": "@acme/web",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "@acme/web", "version": "1.0.0"},
            "node_modules/express": {"version": "4.18.2"},
        },
    }
    res = discover_project_files(
        [
            ("package.json", json.dumps(pkg).encode()),
            ("package-lock.json", json.dumps(lock).encode()),
        ]
    )
    assert res.status == "COMPLETE"
    assert res.detected_ecosystems == ("npm",)
    express_decl = next(
        c for c in res.components if c.name == "express" and c.provenance == "npm:package.json"
    )
    assert express_decl.declared_version == "^4.18.0"
    assert express_decl.resolved_version is None
    express_lock = next(
        c for c in res.components if c.name == "express" and c.provenance == "npm:package-lock:v3"
    )
    assert express_lock.resolved_version == "4.18.2"


def test_python_pyproject_requirements_and_lockfiles() -> None:
    pyproject = b'[project]\nname = "app"\ndependencies = ["fastapi>=0.110,<1.0"]\n'
    reqs = b'# comment\nhttpx[http2]>=0.27.0; python_version >= "3.11"\n-e ./local\n'
    poetry_lock = b'[[package]]\nname = "fastapi"\nversion = "0.115.0"\ncategory = "main"\n'
    uv_lock = b'[[package]]\nname = "httpx"\nversion = "0.27.2"\n'
    pipfile_lock = json.dumps({"default": {"pydantic": {"version": "==2.9.0"}}}).encode()

    res = discover_project_files(
        [
            ("pyproject.toml", pyproject),
            ("requirements.txt", reqs),
            ("poetry.lock", poetry_lock),
            ("uv.lock", uv_lock),
            ("Pipfile.lock", pipfile_lock),
        ]
    )
    assert res.status == "COMPLETE"
    assert res.detected_ecosystems == ("python",)
    assert any("unsupported requirement syntax" in w for w in res.warnings)
    assert any(c.name == "fastapi" and c.resolved_version == "0.115.0" for c in res.components)
    assert any(c.name == "httpx" and c.resolved_version == "0.27.2" for c in res.components)
    assert any(c.name == "pydantic" and c.resolved_version == "2.9.0" for c in res.components)


def test_sbom_cyclonedx_and_spdx_formats() -> None:
    cdx_json = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {
                    "bom-ref": "c1",
                    "name": "lodash",
                    "version": "4.17.21",
                    "purl": "pkg:npm/lodash@4.17.21",
                }
            ],
            "dependencies": [{"ref": "c1", "dependsOn": []}],
        }
    ).encode()
    cdx_xml = (
        b'<bom xmlns="http://cyclonedx.org/schema/bom/1.5">'
        b"<components><component><name>urllib3</name><version>2.2.0</version></component></components>"
        b"</bom>"
    )
    spdx_json = json.dumps(
        {
            "spdxVersion": "SPDX-2.3",
            "packages": [{"SPDXID": "SPDXRef-1", "name": "requests", "versionInfo": "2.32.0"}],
            "relationships": [],
        }
    ).encode()
    spdx_tv = b"SPDXVersion: SPDX-2.3\nPackageName: click\nPackageVersion: 8.1.7\n"

    res = discover_project_files(
        [
            ("bom.json", cdx_json),
            ("bom.xml", cdx_xml),
            ("spdx.json", spdx_json),
            ("sbom.spdx", spdx_tv),
        ]
    )
    assert res.status == "COMPLETE"
    assert res.detected_ecosystems == ("sbom",)
    names = {c.name for c in res.components}
    assert {"lodash", "urllib3", "requests", "click"}.issubset(names)


def test_mcp_config_and_manifest_and_partial_and_determinism() -> None:
    cfg = json.dumps(
        {
            "mcpServers": {
                "docs": {"command": "npx", "args": ["-y", "docs-mcp"], "env": {"API_KEY": "secret"}}
            }
        }
    ).encode()
    man = json.dumps(
        {
            "tools": [
                {
                    "name": "read_docs",
                    "description": "Read docs",
                    "inputSchema": {"type": "object", "properties": {}},
                }
            ]
        }
    ).encode()

    r1 = discover_project_files([("mcp.json", cfg), ("tools.json", man), ("README.md", b"# Hi")])
    r2 = discover_project_files([("README.md", b"# Hi"), ("tools.json", man), ("mcp.json", cfg)])
    assert r1 == r2
    assert r1.status == "PARTIAL"
    assert len(r1.unsupported_files) == 1
    assert any(
        c.component_type == ComponentType.MCP_SERVER and c.name == "docs" for c in r1.components
    )


def test_security_malformed_and_xml_dtd_and_invalid_utf8() -> None:
    bad_xml = b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><bom xmlns="http://cyclonedx.org/schema/bom/1.5"/>'
    res = discover_project_files(
        [
            ("package.json", b"{not-json"),
            ("pyproject.toml", b"[broken"),
            ("bom.xml", bad_xml),
            ("requirements.txt", b"\xff\xfe"),
        ]
    )
    assert res.status == "FAILED"
    assert len(res.failed_files) == 4


def test_binary_files_classified_as_unsupported_not_failed() -> None:
    res = discover_project_files(
        [
            ("requirements.txt", b"fastapi==0.115.0\n"),
            ("docs/diagram.png", b"\x89PNG\r\n\x1a\n\x00\x00"),
            ("docs/spec.pdf", b"%PDF-1.4\n\xff\xfe\x00"),
            ("docs/report.docx", b"PK\x03\x04\x00\x00"),
        ]
    )
    assert res.status == "PARTIAL"
    assert res.failed_files == ()
    assert [u.path for u in res.unsupported_files] == [
        "docs/diagram.png",
        "docs/report.docx",
        "docs/spec.pdf",
    ]
    assert all(u.status == "UNSUPPORTED" for u in res.unsupported_files)
    assert len(res.components) == 1


def test_cyclonedx_and_spdx_json_relationships_and_duplicate_guards() -> None:
    import json

    cdx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "components": [
            {"bom-ref": "ref-app", "name": "my-app", "version": "1.0.0", "type": "application"},
            {"bom-ref": "ref-lib", "name": "requests", "version": "2.32.0", "type": "library"},
        ],
        "dependencies": [
            {"ref": "ref-app", "dependsOn": ["ref-lib", "ref-missing"]},
        ],
    }
    res_cdx = discover_project_files([("bom.cdx.json", json.dumps(cdx).encode("utf-8"))])
    assert len(res_cdx.components) == 2
    assert len(res_cdx.relationships) == 2

    cdx_dup = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "components": [
            {"bom-ref": "dup-ref", "name": "a", "version": "1.0.0", "type": "library"},
            {"bom-ref": "dup-ref", "name": "b", "version": "1.0.0", "type": "library"},
        ],
    }
    res_cdx_dup = discover_project_files([("dup.cdx.json", json.dumps(cdx_dup).encode("utf-8"))])
    assert "dup.cdx.json" in res_cdx_dup.failed_files

    spdx = {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            {"SPDXID": "SPDXRef-app", "name": "my-app", "versionInfo": "1.0.0"},
            {"SPDXID": "SPDXRef-lib", "name": "urllib3", "versionInfo": "2.2.0"},
        ],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-app",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": "SPDXRef-lib",
            }
        ],
    }
    res_spdx = discover_project_files([("bom.spdx.json", json.dumps(spdx).encode("utf-8"))])
    assert len(res_spdx.components) == 2
    assert len(res_spdx.relationships) == 1

    spdx_dup = {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            {"SPDXID": "SPDXRef-dup", "name": "a", "versionInfo": "1.0.0"},
            {"SPDXID": "SPDXRef-dup", "name": "b", "versionInfo": "1.0.0"},
        ],
    }
    res_spdx_dup = discover_project_files([("dup.spdx.json", json.dumps(spdx_dup).encode("utf-8"))])
    assert "dup.spdx.json" in res_spdx_dup.failed_files


def test_python_requirements_constraints_vs_poetry_lock_and_malformed() -> None:
    # 1. requirements.txt constraint alone -> declared_version only, resolved_version is None
    req_only = discover_project_files([("requirements.txt", b"fastapi>=0.115.0\n")])
    assert len(req_only.components) == 1
    assert req_only.components[0].declared_version == ">=0.115.0"
    assert req_only.components[0].resolved_version is None
    assert req_only.relationships == ()

    # 2. Valid poetry.lock -> explicit resolved_version
    poetry_lock = (
        b'[[package]]\nname = "fastapi"\nversion = "0.115.0"\ncategory = "main"\noptional = false\n'
    )
    locked = discover_project_files([("poetry.lock", poetry_lock)])
    assert len(locked.components) == 1
    assert locked.components[0].name == "fastapi"
    assert locked.components[0].resolved_version == "0.115.0"

    # 3. Malformed poetry.lock -> failed_files, no fabricated components or edges
    bad_lock = discover_project_files([("poetry.lock", b"[[package\nbad toml ===")])
    assert "poetry.lock" in bad_lock.failed_files
    assert bad_lock.components == ()
    assert bad_lock.relationships == ()
