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


def _keepalive_options(log=None) -> list[tuple[str, int]]:
    """
    gRPC keepalive tuned to survive Dremio's HTTP/2 ping-flood protection.

    The server sends GOAWAY("too_many_pings") / ENHANCE_YOUR_CALM and closes the
    socket if the client pings too often or pings while no RPC is active. So the
    SAFE defaults here:
      - permit_without_calls = 0  -> only ping during an active call (e.g. the
        do_get stream while Dremio computes — exactly when we need it), never on an
        idle channel. This is the single most important setting.
      - keepalive_time_ms = 30000 -> ping every 30s, not sub-second.
      - we DO NOT override max_pings_without_data / min_time_between_pings unless you
        explicitly ask; their defaults are what keep Dremio from GOAWAY-ing you.

    Every value is overridable by env var so you can match whatever your real client
    uses, or push the interval below a short idle timeout if you must.
    """
    def i(name: str, default: int) -> int:
        return int(os.environ.get(name, default))

    opts = [
        ("grpc.keepalive_time_ms", i("GRPC_KEEPALIVE_TIME_MS", 30000)),
        ("grpc.keepalive_timeout_ms", i("GRPC_KEEPALIVE_TIMEOUT_MS", 10000)),
        ("grpc.keepalive_permit_without_calls", i("GRPC_KEEPALIVE_PERMIT_WITHOUT_CALLS", 0)),
    ]
    # Only touch the ping-flood guards if explicitly requested — overriding these is
    # what triggered the "Socket closed" GOAWAY with the old aggressive defaults.
    if "GRPC_MAX_PINGS_WITHOUT_DATA" in os.environ:
        opts.append(("grpc.http2.max_pings_without_data", i("GRPC_MAX_PINGS_WITHOUT_DATA", 2)))
    if "GRPC_MIN_TIME_BETWEEN_PINGS_MS" in os.environ:
        opts.append(("grpc.http2.min_time_between_pings_ms",
                     i("GRPC_MIN_TIME_BETWEEN_PINGS_MS", 15000)))
    if log:
        log.info("gRPC keepalive options: %s", opts)
    return opts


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

    # phase tracks how far the lifecycle got, so we can state plainly whether the
    # query was actually launched on Dremio (vs. failing before submission).
    #   created -> authed -> submitted -> streaming -> receiving -> complete
    row = {"keepalive": keepalive, "outcome": "fail", "duration_s": None,
           "rows": None, "batches": 0, "failure_mode": None, "detail": None,
           "first_batch_s": None, "do_get_s": None,
           "phase": "connecting", "query_launched": False}

    mon = SocketMonitor(dest_ip, cfg.port, log).start()
    client = None
    try:
        opts = {"generic_options": _keepalive_options(log)} if keepalive else {}
        if cfg.tls and cfg.tls_insecure:
            opts["disable_server_verification"] = True
        mark("connect: FlightClient")
        client = flight.FlightClient(cfg.uri, **opts)
        row["phase"] = "created"

        mark("auth: authenticate_basic_token")
        bearer = client.authenticate_basic_token(cfg.user, cfg.password)
        call_opts = flight.FlightCallOptions(headers=[bearer])
        row["phase"] = "authed"

        # get_flight_info submits the SQL to Dremio: it plans and starts executing the
        # query before returning the FlightInfo. A successful return therefore means the
        # query WAS launched on Dremio and is running server-side.
        mark("get_flight_info (submitting query to Dremio)")
        descriptor = flight.FlightDescriptor.for_command(sql)
        info = client.get_flight_info(descriptor, call_opts)
        row["phase"] = "submitted"
        row["query_launched"] = True
        log.info("  QUERY LAUNCHED ON DREMIO: yes (Dremio accepted and is executing it)")

        mark("do_get (stream open; server now computing)")
        marks_do_get = marks.get("do_get (stream open; server now computing)")
        reader = client.do_get(info.endpoints[0].ticket, call_opts)
        row["phase"] = "streaming"

        total_rows = 0
        batches = 0
        for chunk in reader:
            if batches == 0:
                mark("first batch arrived")
                row["first_batch_s"] = marks["first batch arrived"]
                row["phase"] = "receiving"
            batches += 1
            if chunk.data is not None:
                total_rows += chunk.data.num_rows
        mark("stream drained")
        row["phase"] = "complete"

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
        launched = "yes" if row["query_launched"] else "no"
        log.error("FAIL after %.3fs during phase '%s' (query launched on Dremio: %s): %s: %s",
                  row["duration_s"], row["phase"], launched,
                  row["failure_mode"], row["detail"])
        if row["query_launched"]:
            log.error("  -> the close happened WHILE the query was executing on Dremio "
                      "(matches the reported symptom: mid-query connection drop)")
        else:
            log.error("  -> failed BEFORE the query reached Dremio (phase '%s') — this "
                      "attempt is a connect/auth problem, not the mid-query drop",
                      row["phase"])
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
    oks = [r for r in results if r["outcome"] == "ok"]
    launched = [r for r in results if r["query_launched"]]
    # Failures split by whether Dremio actually got the query:
    fail_mid_query = [r for r in failures if r["query_launched"]]
    fail_pre_submit = [r for r in failures if not r["query_launched"]]
    summary = {
        "iterations": cfg.iterations,
        "keepalive": keepalive,
        "failures": len(failures),
        "failure_rate": round(len(failures) / cfg.iterations, 3) if cfg.iterations else None,
        "failure_modes": sorted({r["failure_mode"] for r in failures if r["failure_mode"]}),
        "query_launched_count": len(launched),
        "fail_mid_query": len(fail_mid_query),      # launched on Dremio, then dropped
        "fail_pre_submit": len(fail_pre_submit),    # died at connect/auth, never reached Dremio
        "fail_phases": sorted({r["phase"] for r in failures}),
        "max_ok_duration_s": max((r["duration_s"] for r in oks), default=None),
        "results": results,
    }
    # Guard against the "it completed too fast to reproduce anything" trap.
    if oks and summary["max_ok_duration_s"] is not None and summary["max_ok_duration_s"] < 30:
        log.warning("all successful queries finished in <30s (max %.1fs) — too fast to "
                    "exercise a long idle window. Your real failures are on long queries, "
                    "so set DREMIO_SQL to a query that computes for as long as those "
                    "(you mentioned 500s+) to reproduce the mid-stream drop.",
                    summary["max_ok_duration_s"])
    log.info("SUMMARY: %d/%d failed (%.0f%%), modes=%s", len(failures), cfg.iterations,
             100 * summary["failure_rate"], summary["failure_modes"])
    log.info("  query launched on Dremio in %d/%d attempts; of the %d failures: "
             "%d were MID-QUERY (launched then dropped), %d failed before submission "
             "(phases=%s)", len(launched), cfg.iterations, len(failures),
             len(fail_mid_query), len(fail_pre_submit), summary["fail_phases"])

    # Detect the self-inflicted keepalive ping-flood: failures before submission whose
    # detail mentions a socket close / GOAWAY. That's the server rejecting our pings,
    # not a finding about the network.
    if keepalive:
        goaway = [r for r in fail_pre_submit
                  if r.get("detail") and any(s in r["detail"].lower() for s in
                     ("socket closed", "too_many_pings", "enhance_your_calm", "goaway"))]
        if goaway:
            summary["keepalive_rejected_by_server"] = len(goaway)
            log.warning("  ⚠️ %d keepalive attempts were killed by the server before the "
                        "query ran ('Socket closed'/GOAWAY) — your keepalive pings are too "
                        "aggressive for Dremio. Relax them: set "
                        "GRPC_KEEPALIVE_PERMIT_WITHOUT_CALLS=0 and a larger "
                        "GRPC_KEEPALIVE_TIME_MS, and do NOT set GRPC_MAX_PINGS_WITHOUT_DATA. "
                        "This is a client-config issue, not evidence about the network.",
                        len(goaway))
    return summary


def _write_csv(path: Path, summary: dict) -> None:
    cols = ["iteration", "keepalive", "outcome", "phase", "query_launched",
            "duration_s", "do_get_s", "first_batch_s", "rows", "batches",
            "failure_mode", "detail"]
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
