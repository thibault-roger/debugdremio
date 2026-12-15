"""
Module D: reproduce the real failure with full client + socket telemetry.

Runs the actual Dremio Arrow Flight query the failing process runs, but wrapped in
instrumentation so that when the silent drop happens we capture *where in the
lifecycle* and *with what error*:

  - monotonic timestamps for connect / auth / get_flight_info / do_get / each batch
  - the gap between do_get and the first batch — the idle compute window where the
    middlebox drop bites
  - the exact Flight/gRPC error type + status + detail on failure
  - a background SocketMonitor recording when the kernel's connection died
  - gRPC wire tracing (GRPC_VERBOSITY / GRPC_TRACE) into the module log

It loops ITERATIONS times (the failure is random) and appends every outcome to
results.csv so you get a failure rate, not a single anecdote. Pass keepalive on/off
to A/B test the fix.

Run standalone:  python -m diag.flight_probe            # keepalive OFF (reproduce)
                 python -m diag.flight_probe --keepalive # keepalive ON (test fix)
"""
from __future__ import annotations

import csv
import json
import os
import socket
import sys
import time
from pathlib import Path

from diag.common import DEFAULT_PROBE_SQL, Config, get_logger, load_config, out_dir
from diag.socket_monitor import SocketMonitor


def _enable_grpc_tracing() -> None:
    # Only set if the user hasn't; these make gRPC log the TCP/HTTP2 close reason.
    os.environ.setdefault("GRPC_VERBOSITY", "DEBUG")
    # http + tcp show the stream close; call_error shows the gRPC status. We leave out
    # connectivity_state (very noisy) — set GRPC_TRACE yourself to add it back.
    os.environ.setdefault("GRPC_TRACE", "http,tcp,call_error")


def _keepalive_options() -> list[tuple[str, int]]:
    """Aggressive gRPC keepalive so the path sees traffic during the idle compute."""
    return [
        ("grpc.keepalive_time_ms", 30000),
        ("grpc.keepalive_timeout_ms", 10000),
        ("grpc.keepalive_permit_without_calls", 1),
        ("grpc.http2.max_pings_without_data", 0),
        ("grpc.http2.min_time_between_pings_ms", 15000),
    ]


def _resolve_ip(cfg: Config) -> str:
    try:
        return socket.getaddrinfo(cfg.host, cfg.port, proto=socket.IPPROTO_TCP)[0][4][0]
    except OSError:
        return cfg.host


def _classify_error(exc: BaseException) -> str:
    """Short failure-mode label from a Flight/gRPC exception type."""
    name = type(exc).__name__
    # pyarrow raises FlightUnavailableError / FlightInternalError / FlightCancelledError /
    # FlightTimedOutError — the name alone is the most useful grouping key.
    return name


def one_query(cfg: Config, sql: str, keepalive: bool, dest_ip: str, log) -> dict:
    """Run a single query attempt with full lifecycle timing. Returns a result row."""
    import pyarrow.flight as flight

    marks: dict[str, float] = {}
    t0 = time.monotonic()

    def mark(name: str) -> None:
        marks[name] = time.monotonic() - t0
        log.info("  t+%7.3fs  %s", marks[name], name)

    row = {"keepalive": keepalive, "outcome": "fail", "duration_s": None,
           "rows": None, "batches": 0, "failure_mode": None, "detail": None,
           "first_batch_s": None, "do_get_s": None}

    mon = SocketMonitor(dest_ip, cfg.port, log).start()
    client = None
    try:
        opts = {"generic_options": _keepalive_options()} if keepalive else {}
        if cfg.tls and cfg.tls_insecure:
            opts["disable_server_verification"] = True
        mark("connect: FlightClient")
        client = flight.FlightClient(cfg.uri, **opts)

        mark("auth: authenticate_basic_token")
        bearer = client.authenticate_basic_token(cfg.user, cfg.password)
        call_opts = flight.FlightCallOptions(headers=[bearer])

        # Dremio's Flight endpoint accepts the raw SQL string as the command.
        mark("get_flight_info")
        descriptor = flight.FlightDescriptor.for_command(sql)
        info = client.get_flight_info(descriptor, call_opts)

        mark("do_get (stream open; server now computing)")
        marks_do_get = marks.get("do_get (stream open; server now computing)")
        reader = client.do_get(info.endpoints[0].ticket, call_opts)

        total_rows = 0
        batches = 0
        for chunk in reader:
            if batches == 0:
                mark("first batch arrived")
                row["first_batch_s"] = marks["first batch arrived"]
            batches += 1
            if chunk.data is not None:
                total_rows += chunk.data.num_rows
        mark("stream drained")

        row.update(outcome="ok", duration_s=round(time.monotonic() - t0, 3),
                   rows=total_rows, batches=batches, do_get_s=marks_do_get)
        log.info("OK: %d rows in %d batches, %.3fs", total_rows, batches, row["duration_s"])

    except BaseException as exc:  # noqa: BLE001 - we want to record *any* failure mode
        row.update(
            outcome="fail",
            duration_s=round(time.monotonic() - t0, 3),
            failure_mode=_classify_error(exc),
            detail=str(exc).replace("\n", " ")[:500],
            do_get_s=marks.get("do_get (stream open; server now computing)"),
        )
        log.error("FAIL after %.3fs: %s: %s",
                  row["duration_s"], row["failure_mode"], row["detail"])
    finally:
        samples = mon.stop()
        # Correlate the socket's death with the query clock: offset of the last
        # sample that still showed the connection present, relative to t0.
        present = [s["t"] for s in samples if s["present"]]
        row["socket_present_samples"] = len(present)
        row["socket_last_seen_s"] = round(present[-1] - t0, 3) if present else None
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass
    return row


def run(cfg: Config, keepalive: bool, log) -> dict:
    _enable_grpc_tracing()
    sql = cfg.sql or DEFAULT_PROBE_SQL
    dest_ip = _resolve_ip(cfg)
    log.info("=== flight probe: %d iterations, keepalive=%s, dest=%s:%d ===",
             cfg.iterations, keepalive, dest_ip, cfg.port)
    log.info("SQL: %s", sql if len(sql) < 200 else sql[:200] + " ...")

    results = []
    for i in range(cfg.iterations):
        log.info("--- iteration %d/%d ---", i + 1, cfg.iterations)
        r = one_query(cfg, sql, keepalive, dest_ip, log)
        r["iteration"] = i + 1
        results.append(r)

    failures = [r for r in results if r["outcome"] == "fail"]
    summary = {
        "iterations": cfg.iterations,
        "keepalive": keepalive,
        "failures": len(failures),
        "failure_rate": round(len(failures) / cfg.iterations, 3) if cfg.iterations else None,
        "failure_modes": sorted({r["failure_mode"] for r in failures if r["failure_mode"]}),
        "results": results,
    }
    log.info("SUMMARY: %d/%d failed (%.0f%%), modes=%s", len(failures), cfg.iterations,
             100 * summary["failure_rate"], summary["failure_modes"])
    return summary


def _write_csv(path: Path, summary: dict) -> None:
    cols = ["iteration", "keepalive", "outcome", "duration_s", "do_get_s",
            "first_batch_s", "rows", "batches", "failure_mode", "detail"]
    write_header = not path.exists()
    with path.open("a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        if write_header:
            w.writeheader()
        for r in summary["results"]:
            w.writerow(r)


def main() -> None:
    keepalive = "--keepalive" in sys.argv
    cfg = load_config()
    run_dir = out_dir()
    log = get_logger("flight_probe", run_dir)
    summary = run(cfg, keepalive, log)

    suffix = "keepalive_on" if keepalive else "keepalive_off"
    (run_dir / f"flight_probe_{suffix}.json").write_text(
        json.dumps(summary, indent=2, default=str))
    _write_csv(run_dir / "results.csv", summary)
    log.info("wrote flight_probe_%s.json and results.csv", suffix)


if __name__ == "__main__":
    main()
