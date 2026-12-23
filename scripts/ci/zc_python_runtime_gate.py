#!/usr/bin/env python3
"""Fork-side contract gate for the mirrored ZeroClaw Python runtime.

The Fly image is built from THIS repository, so the exporter, the reporter and
the Gateway Manager that actually reach production are the copies under
`scripts/` here. The full pytest suite lives in the integration repository; this
gate re-checks the invariants that would silently break production if a mirror
drifted, and it runs inside the same `Quality Gate` workflow that gates
`zc-fly-deploy.yml` — so a red assertion here blocks the deploy.

Stdlib only, plus `prometheus-client` (the exporter's parser/encoder).
"""

from __future__ import annotations

import ast
import datetime as dt
from pathlib import Path
import re
import sys
import tomllib
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import zeroclaw_error_report as rep  # noqa: E402
import zeroclaw_metrics as zm  # noqa: E402

FAILURES: list[str] = []


def check(condition: bool, message: str) -> None:
    if not condition:
        FAILURES.append(message)


def samples(exporter: zm.MetricsExporter, metric: str) -> dict:
    from prometheus_client.parser import text_string_to_metric_families

    found = {}
    for family in text_string_to_metric_families(exporter.render().decode()):
        for sample in family.samples:
            if sample.name == metric:
                found[tuple(sorted(sample.labels.items()))] = sample.value
    return found


def check_error_catalog() -> None:
    source = (ROOT / "scripts" / "gateway_manager.py").read_text(encoding="utf-8")
    emitted = set(re.findall(r'code="([a-z][a-z0-9_]*)"', source)) - {
        "invalid_pairing_code"
    }
    canonical: set[str] = set()
    for node in ast.parse(source).body:
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "_CANONICAL_CHILD_ERRORS"
            and isinstance(node.value, ast.Dict)
        ):
            canonical = {
                key.value for key in node.value.keys if isinstance(key, ast.Constant)
            }
    check(bool(canonical), "_CANONICAL_CHILD_ERRORS dict not found in gateway_manager.py")
    missing = (emitted | canonical) - set(zm.ERROR_CATALOG)
    check(not missing, f"error codes missing from ERROR_CATALOG: {sorted(missing)}")
    check(
        set(zm.ERROR_CATALOG.values()) == set(zm.COMPONENTS),
        "ERROR_CATALOG components drifted from the closed component set",
    )


def check_series_are_bounded() -> None:
    exporter = zm.MetricsExporter(targets_provider=lambda: [], max_instances=2)
    errors = samples(exporter, "zc_http_errors_total")
    expected = len(zm.REPORTED_ROUTES) * len(zm.ERROR_CATALOG) + len(zm.ROUTES)
    check(
        len(errors) == expected,
        f"zc_http_errors_total has {len(errors)} series, expected {expected} "
        "— a cartesian code×component product would be silently dropped by Fly",
    )
    check(
        len(samples(exporter, "zc_http_requests_total")) == len(zm.ROUTES) * 2,
        "zc_http_requests_total is not fully pre-initialised",
    )


def check_counting_is_exactly_once() -> None:
    exporter = zm.MetricsExporter(targets_provider=lambda: [], max_instances=2)
    exporter.record_http(path="/webhook", status_code=200, payload={"response": "ok"})
    exporter.record_http(
        path="/webhook",
        status_code=503,
        payload={"error_code": "child_unreachable", "component": "manager"},
    )
    requests = samples(exporter, "zc_http_requests_total")
    check(
        requests[(("outcome", "success"), ("route", "webhook"))] == 1,
        "success is not counted exactly once",
    )
    check(
        sum(samples(exporter, "zc_http_errors_total").values()) == 1,
        "error is not counted exactly once",
    )
    exporter.record_http(path="/nope", status_code=404, payload={"error_code": "x"})
    check(
        requests_route(exporter, "other") == 1,
        "unknown paths do not collapse onto route=other",
    )


def requests_route(exporter: zm.MetricsExporter, route: str) -> float:
    return sum(
        value
        for labels, value in samples(exporter, "zc_http_requests_total").items()
        if dict(labels).get("route") == route
    )


def check_native_filter() -> None:
    body = (
        "# TYPE zeroclaw_heartbeat_ticks_total counter\n"
        "zeroclaw_heartbeat_ticks_total 3\n"
        "# TYPE zeroclaw_errors_total counter\n"
        'zeroclaw_errors_total{component="gateway"} 2\n'
        'zeroclaw_errors_total{component="system"} 9\n'
        "# TYPE zeroclaw_tool_calls_total counter\n"
        'zeroclaw_tool_calls_total{tool="model_invented_name",status="ok"} 5\n'
    ).encode()
    exporter = zm.MetricsExporter(
        targets_provider=lambda: [
            zm.DaemonTarget(
                user_key="tg_1", port=3001, pid=1, started_at=1.0, process_running=True
            )
        ],
        max_instances=2,
        fetch=lambda _url, _timeout: body,
    )
    exporter.poll_once()
    rendered = exporter.render().decode()
    check("model_invented_name" not in rendered, "a tool label leaked into the export")
    check(
        "zeroclaw_tool_calls_total" not in rendered,
        "the tool family leaked into the export",
    )
    check(
        samples(exporter, "zc_daemon_scrape_up")[(("daemon_slot", "00"),)] == 1,
        "an unexpected known-label VALUE wrongly broke a healthy scrape",
    )
    check(
        sum(samples(exporter, "zc_metrics_collection_failures_total").values()) == 0,
        "a healthy scrape reported a collection failure",
    )


def check_exporter_port_floor() -> None:
    try:
        zm.validate_exporter_port(exporter_port=3001, manager_base_port=3001)
    except zm.ExporterConfigError:
        pass
    else:
        FAILURES.append("exporter port validation accepted a colliding port")
    zm.validate_exporter_port(exporter_port=2999, manager_base_port=3001)


def check_report_window_and_contract() -> None:
    window = rep.window_for_date(dt.date(2026, 9, 6), ZoneInfo("Asia/Bishkek"))
    check(
        window.start_utc == dt.datetime(2026, 9, 5, 18, 0, tzinfo=dt.timezone.utc),
        "the daily window is not the Asia/Bishkek calendar day",
    )
    check(rep._scalar([]).render() == rep.UNMEASURED, "an absent family became a zero")
    cases = [
        (200, b'{"status":"ok"}', "application/json", "accepted"),
        (400, b"Bad Request", "text/plain", "failed"),
        (401, b"Unauthorized", "text/plain", "failed"),
        (400, b'{"status":"error","description":"x"}', "application/json", "unknown"),
        (500, b"boom", "text/plain", "unknown"),
    ]
    for status, body, content_type, expected in cases:
        state, _ = rep.classify_response(status, body, content_type)
        check(
            state == expected,
            f"bot response {status}/{content_type} classified {state}, want {expected}",
        )
    # A Fly org/readonly macaroon carries its own scheme; wrapping it in Bearer
    # is a 401 against the live API (measured 2026-09-07).
    check(
        rep.MetricsClient._authorization("FlyV1 fm2_x") == "FlyV1 fm2_x",
        "a Fly macaroon was wrapped in Bearer",
    )
    check(
        rep.MetricsClient._authorization("fo1_x") == "Bearer fo1_x",
        "a scheme-less token lost its Bearer prefix",
    )
    allowed, _ = rep.owner_check({"FLY_MACHINE_ID": "a"})
    check(not allowed, "a missing owner Machine ID did not disable sending")
    allowed, _ = rep.owner_check(
        {"ZEROCLAW_REPORT_OWNER_MACHINE_ID": "a", "FLY_MACHINE_ID": "b"}
    )
    check(not allowed, "a non-owner Machine was allowed to send")


def check_report_flag_is_read() -> None:
    """A declared flag nothing reads is worse than no flag: the operator turns
    the report on, nothing happens, and silence reads as "no errors"."""
    source = (ROOT / "scripts" / "gateway_manager.py").read_text(encoding="utf-8")
    for flag in ("ZEROCLAW_ERROR_REPORT_ENABLED", "ZEROCLAW_EXPORTER_ENABLED"):
        check(
            f'_env_bool("{flag}"' in source,
            f"{flag} is declared in fly.toml but never read by the manager",
        )


def check_completeness_rejects_absent_inputs() -> None:
    import datetime as dt

    window = rep.window_for_date(dt.date(2026, 9, 6), ZoneInfo("Asia/Bishkek"))
    start, end = window.start_utc.timestamp(), window.end_utc.timestamp()
    holed = [
        [start, str(start)],
        [start + 15, str(start + 15)],
        [end - 15, str(end - 15)],
        [end, str(end)],
    ]
    result = rep.assess_completeness(
        snapshot_series=[{"metric": {"instance": "a"}, "values": holed}],
        manager_start_series=[{"metric": {"instance": "a"}, "values": [[start, "1"], [end, "1"]]}],
        daemon_expected=[],
        daemon_up=[],
        daemon_last_success=[],
        daemon_start=[],
        window=window,
    )
    check(
        result.http == rep.INCOMPLETE,
        "a day-long hole in the samples was reported as complete coverage",
    )


def check_slot_identity_includes_instance() -> None:
    """Slot numbers restart at 00 on every Machine; the number alone is not an
    identity, and a last-one-wins lookup hides a broken daemon behind a healthy
    one of the same number."""
    a = rep._slot_of({"metric": {"instance": "a", "daemon_slot": "00"}})
    b = rep._slot_of({"metric": {"instance": "b", "daemon_slot": "00"}})
    check(a != b, "two instances share one slot identity")


def check_child_secret_denylist() -> None:
    source = (ROOT / "scripts" / "gateway_manager.py").read_text(encoding="utf-8")
    for name in ("ZEROCLAW_METRICS_QUERY_TOKEN", "ZEROCLAW_REPORT_OWNER_MACHINE_ID"):
        check(
            f'"{name}",' in source,
            f"{name} is not removed from the child environment before Popen",
        )


def check_native_v3_gateway_config() -> None:
    import gateway_manager as gm

    source = (ROOT / "config.fly.toml.template").read_text(encoding="utf-8")
    rendered = gm.WorkspaceBootstrapper._rewrite_gateway_config(
        source, host="127.0.0.1", port=3011
    )
    for text in (source, rendered):
        config = tomllib.loads(text)
        check(config["schema_version"] == 3, "runtime template is not native V3")
        check("channels_config" not in config, "native V3 contains legacy channels")
        check(config.get("channels") == {"cli": True}, "native V3 channel defaults drifted")
    check(tomllib.loads(rendered)["gateway"]["port"] == 3011, "gateway port was not rewritten")
    legacy = gm.WorkspaceBootstrapper._rewrite_gateway_config(
        "schema_version = 2\n[gateway]\nport = 3000\n",
        host="127.0.0.1", port=3011,
    )
    check(
        tomllib.loads(legacy)["channels_config"]["webhook"]["port"] == 3011,
        "legacy webhook port compatibility drifted",
    )


def main() -> int:
    for probe in (
        check_error_catalog,
        check_series_are_bounded,
        check_counting_is_exactly_once,
        check_native_filter,
        check_exporter_port_floor,
        check_report_window_and_contract,
        check_report_flag_is_read,
        check_completeness_rejects_absent_inputs,
        check_slot_identity_includes_instance,
        check_child_secret_denylist,
        check_native_v3_gateway_config,
    ):
        try:
            probe()
        except Exception as exc:  # a crashing probe is a failing probe
            FAILURES.append(f"{probe.__name__} raised {exc.__class__.__name__}: {exc}")
    if FAILURES:
        print("PYTHON RUNTIME GATE FAILED", file=sys.stderr)
        for failure in FAILURES:
            print(f"  - {failure}", file=sys.stderr)
        return 1
    print("python runtime gate: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
