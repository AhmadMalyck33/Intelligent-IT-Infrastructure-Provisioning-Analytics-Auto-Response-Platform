#!/usr/bin/env python3
"""Measure loopback dashboard document and initial-data GET latency."""

import argparse
import concurrent.futures
import ipaddress
import json
import math
import os
import statistics
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import requests


REPETITIONS = 20
DASHBOARD_TARGET_MS = 3000
DEFAULT_TIMEOUT_SECONDS = 30
DASHBOARD_GET_ENDPOINTS = (
    ("systems", "/api/systems/"),
    ("provisioning_logs", "/api/provisioning-logs/"),
    ("attack_runs", "/api/attack-runs/"),
    ("log_samples", "/api/log-samples/"),
    ("ai_rules", "/api/ai-rules/"),
    ("evaluations", "/api/evaluations/"),
    ("baseline_comparisons", "/api/baseline-comparisons/"),
    ("auto_responses", "/api/auto-responses/"),
    ("recoveries", "/api/recovery/"),
    ("results_summary", "/api/results/summary"),
    ("health", "/health"),
)
EXCLUDED_ENDPOINTS = [{
    "path": "/api/splunk/connection",
    "reason": (
        "This dashboard GET calls the upstream Splunk REST service; it is "
        "excluded to keep the benchmark scoped to loopback API requests."
    ),
}]
_THREAD_LOCAL = threading.local()


class BenchmarkError(RuntimeError):
    """Raised when benchmark configuration or report writing fails."""


def validate_loopback_url(value, *, allow_path=False):
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except (AttributeError, ValueError) as error:
        raise BenchmarkError(
            "URL must be HTTP loopback with an explicit port."
        ) from error

    is_loopback = hostname == "localhost"
    if hostname:
        try:
            is_loopback = is_loopback or ipaddress.ip_address(
                hostname
            ).is_loopback
        except ValueError:
            pass
    path_is_valid = allow_path or parsed.path in ("", "/")
    if (
        parsed.scheme != "http"
        or not is_loopback
        or port is None
        or parsed.username is not None
        or parsed.password is not None
        or not path_is_valid
        or parsed.query
        or parsed.fragment
    ):
        raise BenchmarkError(
            "URL must use http://localhost or an HTTP loopback address, "
            "include a port, and contain no credentials or query string."
        )
    return value.rstrip("/")


def _session_for_thread():
    session = getattr(_THREAD_LOCAL, "session", None)
    if session is None:
        session = requests.Session()
        session.trust_env = False
        _THREAD_LOCAL.session = session
    return session


def measure_get(url, api_key, timeout_seconds, expected_content):
    headers = {"X-API-Key": api_key} if api_key else {}
    started = time.perf_counter()
    try:
        response = _session_for_thread().get(
            url,
            headers=headers,
            timeout=timeout_seconds,
            allow_redirects=False,
        )
        body = response.content
        if response.status_code != 200:
            return {
                "elapsed_ms": None,
                "status_code": response.status_code,
                "error": f"http_{response.status_code}",
            }
        if expected_content == "html":
            if b"<html" not in body.lower():
                return {
                    "elapsed_ms": None,
                    "status_code": response.status_code,
                    "error": "unexpected_document",
                }
        else:
            try:
                json.loads(body)
            except (TypeError, ValueError):
                return {
                    "elapsed_ms": None,
                    "status_code": response.status_code,
                    "error": "invalid_json",
                }
        elapsed_ms = (time.perf_counter() - started) * 1000
        return {
            "elapsed_ms": elapsed_ms,
            "status_code": response.status_code,
            "error": None,
        }
    except requests.RequestException as error:
        return {
            "elapsed_ms": None,
            "status_code": None,
            "error": type(error).__name__,
        }


def _percentile_95(values):
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return ordered[index]


def summarize(samples):
    values = [
        sample["elapsed_ms"]
        for sample in samples
        if sample.get("error") is None
        and isinstance(sample.get("elapsed_ms"), (int, float))
    ]
    complete = len(values) == REPETITIONS
    return {
        "status": "MEASURED" if complete else "NOT_MEASURED",
        "successful_repetitions": len(values),
        "required_repetitions": REPETITIONS,
        "median_ms": statistics.median(values) if complete else None,
        "p95_ms": _percentile_95(values) if complete else None,
        "errors": [
            {
                "repetition": sample["repetition"],
                "error": sample["error"],
                "status_code": sample.get("status_code"),
            }
            for sample in samples
            if sample.get("error") is not None
        ],
        "samples_ms": values,
    }


def performance_result(summary, target_ms=DASHBOARD_TARGET_MS):
    if summary["status"] != "MEASURED" or summary["p95_ms"] is None:
        return "NOT_MEASURED"
    return "PASS" if summary["p95_ms"] <= target_ms else "FAIL"


def run_benchmark(
    dashboard_url,
    api_base_url,
    api_key,
    *,
    timeout_seconds=DEFAULT_TIMEOUT_SECONDS,
    request_fn=None,
):
    dashboard_url = validate_loopback_url(
        dashboard_url,
        allow_path=True,
    )
    api_base_url = validate_loopback_url(api_base_url)
    if not api_key or not api_key.strip():
        raise BenchmarkError(
            "Set INFRASECURE_API_KEY in the environment; the key is never "
            "written to the report."
        )
    if timeout_seconds < 1:
        raise BenchmarkError("Timeout must be a positive number of seconds.")
    request_fn = request_fn or measure_get

    document_samples = []
    batch_samples = []
    combined_samples = []
    endpoint_samples = {
        name: [] for name, _ in DASHBOARD_GET_ENDPOINTS
    }

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=len(DASHBOARD_GET_ENDPOINTS)
    ) as executor:
        for repetition in range(1, REPETITIONS + 1):
            document = request_fn(
                dashboard_url,
                None,
                timeout_seconds,
                "html",
            )
            document_sample = {
                "repetition": repetition,
                **document,
            }
            document_samples.append(document_sample)

            batch_started = time.perf_counter()
            future_to_endpoint = {
                executor.submit(
                    request_fn,
                    f"{api_base_url}{path}",
                    api_key,
                    timeout_seconds,
                    "json",
                ): (name, path)
                for name, path in DASHBOARD_GET_ENDPOINTS
            }
            round_results = {}
            for future in concurrent.futures.as_completed(future_to_endpoint):
                name, _ = future_to_endpoint[future]
                try:
                    result = future.result()
                except Exception as error:
                    result = {
                        "elapsed_ms": None,
                        "status_code": None,
                        "error": type(error).__name__,
                    }
                sample = {
                    "repetition": repetition,
                    **result,
                }
                endpoint_samples[name].append(sample)
                round_results[name] = sample
            batch_elapsed_ms = (
                time.perf_counter() - batch_started
            ) * 1000
            batch_success = all(
                sample.get("error") is None
                for sample in round_results.values()
            )
            batch_samples.append({
                "repetition": repetition,
                "elapsed_ms": batch_elapsed_ms if batch_success else None,
                "status_code": 200 if batch_success else None,
                "error": (
                    None
                    if batch_success
                    else "one_or_more_dashboard_gets_failed"
                ),
            })
            if (
                batch_success
                and document.get("error") is None
                and isinstance(document.get("elapsed_ms"), (int, float))
            ):
                combined_samples.append({
                    "repetition": repetition,
                    "elapsed_ms": (
                        document["elapsed_ms"] + batch_elapsed_ms
                    ),
                    "status_code": 200,
                    "error": None,
                })
            else:
                combined_samples.append({
                    "repetition": repetition,
                    "elapsed_ms": None,
                    "status_code": None,
                    "error": "document_or_dashboard_get_failed",
                })

    document_summary = summarize(document_samples)
    batch_summary = summarize(batch_samples)
    combined_summary = summarize(combined_samples)
    return {
        "measurement": {
            "repetitions": REPETITIONS,
            "percentile_method": "nearest-rank p95",
            "dashboard_target_ms": DASHBOARD_TARGET_MS,
            "dashboard_target_result": performance_result(
                combined_summary
            ),
            "api_request_scope": (
                "The 11 safe GET endpoints loaded by dashboard loadAllData; "
                "mutating endpoints and the upstream Splunk connectivity "
                "check are excluded."
            ),
            "dashboard_load_scope": (
                "Synthetic HTTP load time: dashboard HTML document request "
                "plus the parallel initial-data API batch. Browser rendering, "
                "CSS/JavaScript asset downloads, and external CDN timing are "
                "not measured."
            ),
            "browser_render_measured": False,
            "excluded_endpoints": EXCLUDED_ENDPOINTS,
        },
        "dashboard_document_http": document_summary,
        "dashboard_initial_data_api_batch": batch_summary,
        "synthetic_dashboard_load": combined_summary,
        "api_endpoints": [
            {
                "name": name,
                "path": path,
                **summarize(endpoint_samples[name]),
            }
            for name, path in DASHBOARD_GET_ENDPOINTS
        ],
    }


def _format_metric(value):
    return "Not measured" if value is None else f"{value:.2f}"


def render_markdown(report):
    measurement = report["measurement"]
    lines = [
        "# InfraSecure dashboard/API latency measurement",
        "",
        f"- Repetitions: {measurement['repetitions']}",
        f"- Dashboard target: p95 <= {measurement['dashboard_target_ms']} ms",
        f"- Dashboard target result: {measurement['dashboard_target_result']}",
        f"- Percentile method: {measurement['percentile_method']}",
        "",
        measurement["dashboard_load_scope"],
        "",
        "| Measurement | Status | Median ms | p95 ms | Target result |",
        "|---|---|---:|---:|---|",
        (
            "| Dashboard document HTTP | "
            f"{report['dashboard_document_http']['status']} | "
            f"{_format_metric(report['dashboard_document_http']['median_ms'])} | "
            f"{_format_metric(report['dashboard_document_http']['p95_ms'])} | "
            "Not applicable |"
        ),
        (
            "| Initial-data API batch | "
            f"{report['dashboard_initial_data_api_batch']['status']} | "
            f"{_format_metric(report['dashboard_initial_data_api_batch']['median_ms'])} | "
            f"{_format_metric(report['dashboard_initial_data_api_batch']['p95_ms'])} | "
            "Not applicable |"
        ),
        (
            "| Synthetic dashboard load | "
            f"{report['synthetic_dashboard_load']['status']} | "
            f"{_format_metric(report['synthetic_dashboard_load']['median_ms'])} | "
            f"{_format_metric(report['synthetic_dashboard_load']['p95_ms'])} | "
            f"{measurement['dashboard_target_result']} |"
        ),
        "",
        "## Dashboard GET endpoint timings",
        "",
        "| Endpoint | Status | Successful runs | Median ms | p95 ms |",
        "|---|---|---:|---:|---:|",
    ]
    for endpoint in report["api_endpoints"]:
        lines.append(
            f"| `{endpoint['path']}` | {endpoint['status']} | "
            f"{endpoint['successful_repetitions']}/"
            f"{endpoint['required_repetitions']} | "
            f"{_format_metric(endpoint['median_ms'])} | "
            f"{_format_metric(endpoint['p95_ms'])} |"
        )
    lines.extend([
        "",
        "## Scope limits",
        "",
        "- Endpoint timings are for read-only GETs used during dashboard "
        "initialization. Mutating API endpoints are not called.",
        "- `/api/splunk/connection` is excluded because it contacts the "
        "upstream Splunk REST service.",
        "- Synthetic dashboard load is not a browser-rendered page-load "
        "measurement; it excludes asset transfer, JavaScript execution, and "
        "layout/render time.",
        "- A PASS/FAIL is emitted only when all 20 repetitions are successful "
        "and the measured synthetic-load p95 can be compared with the "
        "3-second target. Otherwise the result is NOT_MEASURED.",
        "",
    ])
    return "\n".join(lines)


def write_reports(json_path, markdown_path, report):
    json_path = Path(json_path)
    markdown_path = Path(markdown_path)
    if json_path.resolve() == markdown_path.resolve():
        raise BenchmarkError("JSON and Markdown output paths must differ.")
    for path in (json_path, markdown_path):
        if path.exists():
            raise BenchmarkError(
                f"Refusing to overwrite existing report: {path}"
            )
        path.parent.mkdir(parents=True, exist_ok=True)
    with json_path.open("x", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")
    with markdown_path.open("x", encoding="utf-8") as handle:
        handle.write(render_markdown(report))
    return json_path, markdown_path


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Run 20 loopback-only measurements of dashboard GET endpoints."
        )
    )
    parser.add_argument(
        "--dashboard-url",
        required=True,
        help="loopback URL serving frontend/index.html",
    )
    parser.add_argument(
        "--api-base-url",
        default="http://127.0.0.1:5001",
        help="HTTP loopback API base URL",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=int,
        default=DEFAULT_TIMEOUT_SECONDS,
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        required=True,
    )
    parser.add_argument(
        "--output-markdown",
        type=Path,
        required=True,
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        report = run_benchmark(
            args.dashboard_url,
            args.api_base_url,
            os.environ.get("INFRASECURE_API_KEY"),
            timeout_seconds=args.timeout_seconds,
        )
        write_reports(
            args.output_json,
            args.output_markdown,
            report,
        )
        result = report["measurement"]["dashboard_target_result"]
        print(
            f"Dashboard/API reports written; target result={result}. "
            "This is not a browser-rendered page-load measurement."
        )
        return 0 if result == "PASS" else 1 if result == "FAIL" else 2
    except (BenchmarkError, OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
