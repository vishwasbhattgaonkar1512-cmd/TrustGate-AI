"""Reproducible offline performance benchmark harness for TrustGate AI."""

import argparse
import io
import json
import math
import os
import platform
import statistics
import sys
import time
import tracemalloc
import uuid
import zipfile
from collections.abc import Callable
from typing import Any

from fastapi.testclient import TestClient

from trustgate.api.main import app
from trustgate.core.config import Settings, get_settings
from trustgate.core.identity import ComponentType
from trustgate.core.policy import evaluate_policy
from trustgate.fixtures.github_mcp_demo import (
    GITHUB_MCP_CONFIG,
    GITHUB_MCP_MANIFEST_V141,
    GITHUB_MCP_MANIFEST_V142,
    build_fixture_evidence_blocks,
)
from trustgate.ingestion.archive_validator import validate_zip_bytes
from trustgate.ingestion.parsers import (
    _parse_package_json,
    _parse_pyproject_toml,
    discover_project_files,
)
from trustgate.mcp_security.config_parser import parse_mcp_config
from trustgate.mcp_security.manifest_parser import parse_mcp_manifest
from trustgate.mcp_security.permission_deriver import derive_mcp_permissions
from trustgate.mcp_security.semantic_diff import compute_semantic_diff
from trustgate.security.auth import Role, create_access_token


def _p95(values: list[float]) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))
    return ordered[idx]


def _measure_ms(
    fn: Callable[[], Any], *, runs: int, warmup: int, dataset_size: str
) -> dict[str, Any]:
    for _ in range(warmup):
        fn()
    samples_ms: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter_ns()
        fn()
        t1 = time.perf_counter_ns()
        samples_ms.append((t1 - t0) / 1_000_000.0)
    return {
        "unit": "ms",
        "runs": runs,
        "warmup": warmup,
        "dataset_size": dataset_size,
        "median": round(statistics.median(samples_ms), 4),
        "p95": round(_p95(samples_ms), 4),
        "min": round(min(samples_ms), 4),
        "max": round(max(samples_ms), 4),
    }


def _make_synthetic_zip(
    file_count: int, approx_bytes_per_file: int
) -> tuple[bytes, list[tuple[str, bytes]]]:
    buf = io.BytesIO()
    blobs: list[tuple[str, bytes]] = []
    pkg = json.dumps(
        {"name": "bench-app", "version": "1.0.0", "dependencies": {"express": "^4.18.0"}}
    ).encode()
    blobs.append(("package.json", pkg))
    pad = b"x" * max(0, approx_bytes_per_file - 20)
    for i in range(1, file_count):
        blobs.append((f"docs/file_{i}.md", b"# Bench\n" + pad))
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path, data in blobs:
            zf.writestr(path, data)
    return buf.getvalue(), blobs


def run_offline_benchmarks(*, runs: int = 10, warmup: int = 2) -> dict[str, Any]:
    """Run deterministic offline benchmarks using controlled fixtures."""
    if runs < 1 or warmup < 0:
        raise ValueError("runs must be >= 1 and warmup must be >= 0.")

    z_small, b_small = _make_synthetic_zip(2, 500)
    z_med, b_med = _make_synthetic_zip(20, 1000)
    z_large, b_large = _make_synthetic_zip(100, 1000)

    cfg = parse_mcp_config(GITHUB_MCP_CONFIG, tenant_id="bench")
    m141 = parse_mcp_manifest(GITHUB_MCP_MANIFEST_V141)
    m142 = parse_mcp_manifest(GITHUB_MCP_MANIFEST_V142)
    p141 = derive_mcp_permissions(manifest=m141)
    p142 = derive_mcp_permissions(manifest=m142)
    ev_blocks = build_fixture_evidence_blocks()

    # Memory measurement run independently of timing
    tracemalloc.start()
    validate_zip_bytes(z_large)
    discover_project_files(b_large)
    _, peak_traced_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    # In-process API TestClient setup
    bench_secret = "t" * 40
    tok = create_access_token(
        user_id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        role=Role.DEVELOPER,
        secret_key=bench_secret,
    )
    app.dependency_overrides[get_settings] = lambda: Settings(jwt_secret_key=bench_secret)
    try:
        client = TestClient(app)
        api_health = _measure_ms(
            lambda: client.get("/api/health"),
            runs=runs,
            warmup=warmup,
            dataset_size="1 request",
        )
        api_detect = _measure_ms(
            lambda: client.post(
                "/api/components/detect",
                json={"component_type": "PYPI_PACKAGE", "source": "FastAPI"},
                headers={"Authorization": f"Bearer {tok}"},
            ),
            runs=runs,
            warmup=warmup,
            dataset_size="1 payload",
        )
    finally:
        app.dependency_overrides.clear()

    metrics: dict[str, Any] = {
        "zip_validate_small": _measure_ms(
            lambda: validate_zip_bytes(z_small),
            runs=runs,
            warmup=warmup,
            dataset_size=(
                f"2 files ({len(z_small)} B compressed, "
                f"{sum(len(d) for _, d in b_small)} B uncompressed)"
            ),
        ),
        "zip_validate_medium": _measure_ms(
            lambda: validate_zip_bytes(z_med),
            runs=runs,
            warmup=warmup,
            dataset_size=(
                f"20 files ({len(z_med)} B compressed, "
                f"{sum(len(d) for _, d in b_med)} B uncompressed)"
            ),
        ),
        "zip_validate_large": _measure_ms(
            lambda: validate_zip_bytes(z_large),
            runs=runs,
            warmup=warmup,
            dataset_size=(
                f"100 files ({len(z_large)} B compressed, "
                f"{sum(len(d) for _, d in b_large)} B uncompressed)"
            ),
        ),
        "zip_discover_small": _measure_ms(
            lambda: discover_project_files(b_small),
            runs=runs,
            warmup=warmup,
            dataset_size="2 files",
        ),
        "zip_discover_medium": _measure_ms(
            lambda: discover_project_files(b_med),
            runs=runs,
            warmup=warmup,
            dataset_size="20 files",
        ),
        "zip_discover_large": _measure_ms(
            lambda: discover_project_files(b_large),
            runs=runs,
            warmup=warmup,
            dataset_size="100 files",
        ),
        "parser_npm_package_json": _measure_ms(
            lambda: _parse_package_json(
                "package.json",
                '{"name": "bench-app", "version": "1.0.0", "dependencies": {"express": "^4.18.0"}}',
            ),
            runs=runs,
            warmup=warmup,
            dataset_size="1 package.json",
        ),
        "parser_python_pyproject": _measure_ms(
            lambda: _parse_pyproject_toml(
                "pyproject.toml",
                '[project]\nname = "bench"\ndependencies = ["fastapi>=0.110"]\n',
            ),
            runs=runs,
            warmup=warmup,
            dataset_size="1 pyproject.toml",
        ),
        "mcp_semantic_diff_cosmetic": _measure_ms(
            lambda: compute_semantic_diff(
                prev_config=cfg.servers[0],
                curr_config=cfg.servers[0],
                prev_manifest=m141,
                curr_manifest=m141,
                prev_permissions=p141,
                curr_permissions=p141,
            ),
            runs=runs,
            warmup=warmup,
            dataset_size="github-mcp v1.4.1 (no-op)",
        ),
        "mcp_semantic_diff_escalation": _measure_ms(
            lambda: compute_semantic_diff(
                prev_config=cfg.servers[0],
                curr_config=cfg.servers[0],
                prev_manifest=m141,
                curr_manifest=m142,
                prev_permissions=p141,
                curr_permissions=p142,
            ),
            runs=runs,
            warmup=warmup,
            dataset_size="github-mcp v1.4.1 -> v1.4.2 (repo:write)",
        ),
        "policy_eval_github_mcp_v142": _measure_ms(
            lambda: evaluate_policy(
                component_type=ComponentType.MCP_SERVER,
                evidence_blocks=ev_blocks,
                permission_result=p142,
            ),
            runs=runs,
            warmup=warmup,
            dataset_size="github-mcp v1.4.2 + FIXTURE evidence",
        ),
        "api_health_in_process": api_health,
        "api_detect_in_process": api_detect,
        "memory_peak_traced_bytes": {
            "unit": "bytes",
            "measurement_type": "python_tracemalloc_peak_bytes",
            "value": peak_traced_bytes,
            "dataset_size": "100 files",
        },
        "evidence_adapter_latency": {
            "status": "unavailable",
            "reason": "Offline benchmark does not invoke live HTTP evidence adapters.",
        },
        "assessment_pipeline_latency": {
            "status": "unavailable",
            "reason": "Full 7-stage pipeline requires PostgreSQL session_factory.",
        },
        "worker_and_queue": {
            "status": "unavailable",
            "reason": "Offline benchmark does not connect to PostgreSQL.",
        },
    }

    return {
        "metadata": {
            "python_version": sys.version.split()[0],
            "os": platform.platform(),
            "cpu_model": platform.processor() or "unavailable",
            "cpu_count": os.cpu_count(),
            "ram_available": "unavailable (stdlib-only)",
            "postgresql_version": "unavailable (offline)",
            "network_enabled": False,
            "provenance": "FIXTURE",
            "runs": runs,
            "warmup": warmup,
        },
        "metrics": metrics,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TrustGate AI offline benchmark runner.")
    parser.add_argument("--runs", type=int, default=10)
    parser.add_argument("--warmup", type=int, default=2)
    args = parser.parse_args(argv)
    if args.runs < 1 or args.warmup < 0:
        print(json.dumps({"error": "runs must be >= 1 and warmup must be >= 0"}))
        return 2
    result = run_offline_benchmarks(runs=args.runs, warmup=args.warmup)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
