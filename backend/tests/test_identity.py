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


def test_registry_scoped_npm_and_pypi_identities() -> None:
    npm_public = build_component_identity(
        tenant_id="t1",
        component_type=ComponentType.NPM_PACKAGE,
        source="lodash",
        registry_source="https://registry.npmjs.org",
    )
    npm_private = build_component_identity(
        tenant_id="t1",
        component_type=ComponentType.NPM_PACKAGE,
        source="lodash",
        registry_source="https://npm.internal.corp:8443/team",
    )
    assert npm_public.logical_key != npm_private.logical_key

    pypi_a = build_component_identity(
        tenant_id="t1",
        component_type=ComponentType.PYPI_PACKAGE,
        source="fastapi",
        registry_source="HTTPS://PyPI.org/simple",
    )
    pypi_b = build_component_identity(
        tenant_id="t1",
        component_type=ComponentType.PYPI_PACKAGE,
        source="fastapi",
        registry_source="https://pypi.org/simple",
    )
    assert pypi_a.logical_key == pypi_b.logical_key
    assert pypi_a.registry_source == "https://pypi.org/simple"


def test_registry_none_and_rejected_for_mcp_and_git() -> None:
    no_reg = build_component_identity(
        tenant_id="t1",
        component_type=ComponentType.PYPI_PACKAGE,
        source="fastapi",
    )
    assert no_reg.registry_source is None

    for ctype, src in [
        (ComponentType.MCP_SERVER, "FilesystemServer"),
        (ComponentType.GIT_REPO, "https://github.com/LogicLabs/TrustGate"),
    ]:
        with pytest.raises(IdentityError, match="only supported for npm and PyPI"):
            build_component_identity(
                tenant_id="t1",
                component_type=ctype,
                source=src,
                registry_source="https://registry.npmjs.org",
            )


def test_registry_credentials_and_fragment_secrets_redacted() -> None:
    ident = build_component_identity(
        tenant_id="t1",
        component_type=ComponentType.NPM_PACKAGE,
        source="lodash",
        registry_source="https://user:reg-secret@npm.corp.local/pkg?token=q-secret#access_token=f-secret",
    )
    assert "reg-secret" not in (ident.registry_source or "")
    assert "q-secret" not in (ident.registry_source or "")
    assert "f-secret" not in (ident.registry_source or "")

    git_ident = build_component_identity(
        tenant_id="t1",
        component_type=ComponentType.GIT_REPO,
        source="https://example.com/repo?ref=main#access_token=frag-secret&section=docs",
    )
    assert "frag-secret" not in git_ident.normalized_source
    assert "ref=main" in git_ident.normalized_source
    assert "section=docs" in git_ident.normalized_source

    git_opaque = build_component_identity(
        tenant_id="t1",
        component_type=ComponentType.GIT_REPO,
        source="https://example.com/repo#readme",
    )
    assert git_opaque.normalized_source.endswith("#readme")


def test_forged_key_with_registry_and_secret_safe_errors() -> None:
    with pytest.raises(ValidationError, match="logical_key does not match"):
        ComponentIdentity(
            logical_key="0" * 64,
            tenant_id="t1",
            component_type=ComponentType.PYPI_PACKAGE,
            normalized_source="fastapi",
            display_source="fastapi",
            registry_source="https://pypi.org/simple",
        )

    with pytest.raises(IdentityError) as exc_info:
        build_component_identity(
            tenant_id="t1",
            component_type=ComponentType.GIT_REPO,
            source="not-a-url-secret-12345",
        )
    assert "secret-12345" not in str(exc_info.value)
