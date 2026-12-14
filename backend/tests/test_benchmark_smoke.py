"""Smoke tests for Phase 12.5B offline benchmark runner."""

import json
import math

import pytest

from trustgate.cli.benchmark import run_offline_benchmarks


def test_offline_benchmark_smoke() -> None:
    res = run_offline_benchmarks(runs=3, warmup=1)
    assert res["metadata"]["network_enabled"] is False
    assert res["metadata"]["runs"] == 3
    assert res["metadata"]["warmup"] == 1

    metrics = res["metrics"]
    for key in (
        "zip_validate_small",
        "zip_validate_medium",
        "zip_validate_large",
        "zip_discover_small",
        "zip_discover_medium",
        "zip_discover_large",
        "parser_npm_package_json",
        "parser_python_pyproject",
        "mcp_semantic_diff_cosmetic",
        "mcp_semantic_diff_escalation",
        "policy_eval_github_mcp_v142",
        "api_health_in_process",
        "api_detect_in_process",
    ):
        m = metrics[key]
        assert m["runs"] == 3
        assert math.isfinite(m["median"]) and m["median"] >= 0.0
        assert math.isfinite(m["p95"]) and m["p95"] >= m["median"]

    assert metrics["memory_peak_traced_bytes"]["value"] > 0
    assert metrics["worker_and_queue"]["status"] == "unavailable"
    json.dumps(res)


def test_offline_benchmark_invalid_args() -> None:
    with pytest.raises(ValueError):
        run_offline_benchmarks(runs=0, warmup=0)
