"""Tests for A02.5 Stable Logical Component Identity."""

import pytest
from pydantic import ValidationError

from trustgate.core.identity import (
    ComponentIdentity,
    ComponentType,
    IdentityError,
    build_component_identity,
    normalize_source,
)


def test_deterministic_logical_key_and_tenant_type_isolation() -> None:
    id1 = build_component_identity(
        tenant_id="tenant-a",
        component_type=ComponentType.PYPI_PACKAGE,
        source="fastapi",
    )
    id2 = build_component_identity(
        tenant_id="tenant-a",
        component_type=ComponentType.PYPI_PACKAGE,
        source="fastapi",
    )
    id_other_tenant = build_component_identity(
        tenant_id="tenant-b",
        component_type=ComponentType.PYPI_PACKAGE,
        source="fastapi",
    )
    id_other_type = build_component_identity(
        tenant_id="tenant-a",
        component_type=ComponentType.NPM_PACKAGE,
        source="fastapi",
    )

    assert id1.logical_key == id2.logical_key
    assert len(id1.logical_key) == 64
    assert id1.logical_key != id_other_tenant.logical_key
    assert id1.logical_key != id_other_type.logical_key


def test_pypi_pep503_normalization() -> None:
    a = build_component_identity(
        tenant_id="t1",
        component_type=ComponentType.PYPI_PACKAGE,
        source="My_Pkg.Name",
    )
    b = build_component_identity(
        tenant_id="t1",
        component_type=ComponentType.PYPI_PACKAGE,
        source="my-pkg-name",
    )
    assert a.normalized_source == "my-pkg-name"
    assert a.logical_key == b.logical_key


def test_npm_scoped_and_invalid_uppercase_rejected() -> None:
    scoped = build_component_identity(
        tenant_id="t1",
        component_type=ComponentType.NPM_PACKAGE,
        source="@modelcontextprotocol/server-filesystem",
    )
    assert scoped.normalized_source == "@modelcontextprotocol/server-filesystem"

    with pytest.raises(IdentityError):
        normalize_source("InvalidUpperCase", ComponentType.NPM_PACKAGE)
    with pytest.raises(IdentityError):
        normalize_source("@badscope/", ComponentType.NPM_PACKAGE)


def test_git_url_hostname_normalization_path_case_and_credentials() -> None:
    g1 = build_component_identity(
        tenant_id="t1",
        component_type=ComponentType.GIT_REPO,
        source="HTTPS://user:super-secret@GitHub.COM:443/LogicLabs/TrustGate?token=abc123#main",
    )
    assert "super-secret" not in g1.normalized_source
    assert "super-secret" not in g1.display_source
    assert "abc123" not in g1.normalized_source
    assert "abc123" not in g1.display_source
    assert g1.normalized_source.startswith("https://github.com:443/LogicLabs/TrustGate")


def test_mcp_case_sensitive_identifier_preserved() -> None:
    m1 = build_component_identity(
        tenant_id="t1",
        component_type=ComponentType.MCP_SERVER,
        source="FilesystemServer",
    )
    m2 = build_component_identity(
        tenant_id="t1",
        component_type=ComponentType.MCP_SERVER,
        source="filesystemserver",
    )
    assert m1.normalized_source == "FilesystemServer"
    assert m1.logical_key != m2.logical_key


def test_validation_immutability_and_consistency() -> None:
    ident = build_component_identity(
        tenant_id="t1",
        component_type=ComponentType.PYPI_PACKAGE,
        source="httpx",
    )
    with pytest.raises(ValidationError):
        ident.tenant_id = "t2"  # type: ignore[misc]

    with pytest.raises(ValidationError):
        ComponentIdentity(
            logical_key="0" * 64,
            tenant_id="t1",
            component_type=ComponentType.PYPI_PACKAGE,
            normalized_source="httpx",
            display_source="httpx",
        )

    with pytest.raises(IdentityError):
        build_component_identity(
            tenant_id="   ",
            component_type=ComponentType.PYPI_PACKAGE,
            source="httpx",
        )

    with pytest.raises(IdentityError):
        build_component_identity(
            tenant_id="t1",
            component_type="SBOM_COMPONENT",  # type: ignore[arg-type]
            source="sbom.json",
        )
