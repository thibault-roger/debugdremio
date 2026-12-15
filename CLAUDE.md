# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Purpose

A self-contained diagnostic toolkit for one specific bug: SQL queries to **Dremio over
Arrow Flight SQL** fail **silently and randomly**, with Dremio reporting the connection
closed while the query is still executing. The working hypothesis is a **middlebox
idle-timeout drop** of the post-`DoGet` idle gRPC stream. The toolkit's job is to
**localize where the connection is terminated and prove why**, not to fix the query.

See `README.md` for the full problem statement and the result-reading guide.

## Hard constraints (do not break these)

- **Runs in an air-tight environment** where only `python` and `bash` can be launched.
  Code is developed here, pushed to `https://github.com/thibault-roger/debugdremio.git`,
  and pulled into that infra. There is no way to run the real Dremio query locally.
- **Graceful degradation is mandatory.** Privileges and installed network tools are
  unknown at runtime. Every external tool (`tcpdump`, `mtr`, `traceroute`, `ss`, `dig`,
  `ping`, …) must be probed with `have_tool()` / `command -v` and **skipped with a clear
  log line** if absent — never hard-fail. Linux-only socket options are guarded with
  `hasattr(socket, ...)`.
- **No secrets in code or logs.** All config comes from `config.env` (git-ignored; only
  `config.env.example` is committed). `Config.redacted()` masks the password; never log
  `cfg.password`.
- **Standard library only in `diag/common.py`** so helpers import even before
  `pip install`. The only third-party dependency is `pyarrow` (Flight client), imported
  **lazily inside `flight_probe.py`**, never at module top level elsewhere.

## Commands

```bash
pip install -r requirements.txt
cp config.env.example config.env        # fill in host/port/user/password
bash run_diagnostics.sh                 # full run -> out/<UTC-timestamp>/

bash run_diagnostics.sh --only idle         # one module (path|idle|flight|report)
bash run_diagnostics.sh --iterations 20     # more flight reproductions

# Run a single module directly (orchestrator sets these for you):
DIAG_OUT=out/dev PYTHONPATH=. python -m diag.idle_probe
DIAG_OUT=out/dev PYTHONPATH=. python -m diag.flight_probe --keepalive

# Static checks (safe without credentials or a live Dremio):
python -m py_compile diag/*.py
bash -n run_diagnostics.sh scripts/*.sh
# Smoke test graceful degradation against a dead port:
DREMIO_HOST=127.0.0.1 DREMIO_PORT=32010 DREMIO_USER=x DREMIO_PASSWORD=x \
  ITERATIONS=1 IDLE_STEPS=1,2 bash run_diagnostics.sh
```

## Architecture

The orchestrator `run_diagnostics.sh` sources `config.env`, creates `out/<timestamp>/`,
exports it as `DIAG_OUT`, prints the capability matrix, runs the modules, and finally
`diag/report.py` aggregates per-module JSON into `SUMMARY.md`.

Each module is independently runnable as `python -m diag.<name>` and writes both a
`<name>.log` (via `get_logger`) and a `<name>.json` into `DIAG_OUT`. Contracts:

- `diag/common.py` — the shared base: `Config` + `load_config()` (env → typed config),
  `get_logger()` (UTC timestamps, stderr + file), `out_dir()`/`new_run_dir()`,
  `have_tool()`/`is_root()`/`can_sudo()`/`capability_matrix()`, and `DEFAULT_PROBE_SQL`
  (a long server-side query that maximizes the idle window with a tiny result). Everything
  else imports from here.
- `diag/idle_probe.py` — **the decisive module.** `sweep()` opens a bare TCP/TLS socket,
  holds it idle per `IDLE_STEPS`, then `_liveness()` classifies the outcome
  (`ALIVE`/`RST`/`FIN`/`SILENT_DROP`/`INCONCLUSIVE`) via a passive check then an active
  probe, using Linux `TCP_INFO` to catch silent drops. Runs the sweep keepalive-off then
  keepalive-on and emits a `verdict`.
- `diag/flight_probe.py` — reproduces the real failure with `pyarrow.flight`. Dremio's
  Flight endpoint takes the **raw SQL string** as the command
  (`FlightDescriptor.for_command(sql)`), and auth is
  `client.authenticate_basic_token(user, password)` → a bearer header passed in
  `FlightCallOptions` on every call. Records monotonic lifecycle marks (the
  `do_get_s`→`first_batch_s` gap is the idle window), loops `ITERATIONS`, and A/B tests
  gRPC keepalive options (`--keepalive`). Enables `GRPC_TRACE`/`GRPC_VERBOSITY`.
- `diag/socket_monitor.py` — background thread used by `flight_probe`; snapshots the
  connection via `ss -tin` → `/proc/net/tcp` → `netstat`, logging state transitions.
- `scripts/path_discovery.sh` — external-tool path tracing (TCP traceroute to the real
  port, `mtr`, `tracepath`/DF-bit MTU sweep, DNS). `diag/path_discovery.py` covers the
  socket/TLS/DNS parts that are cleaner from Python.
- `scripts/capture.sh start|stop` — optional `tcpdump` capture around the flight probe.

## Conventions

- Keep modules runnable standalone and additive: a new probe is a new `diag/<name>.py`
  with a `run(cfg, log) -> dict` + `main()`, wired into `run_diagnostics.sh` and
  `diag/report.py`. Don't couple modules to each other (only `flight_probe` uses
  `socket_monitor`, by direct import).
- Prefer the **least invasive** probe that answers the question; this tool runs against
  production infra. The idle probe deliberately sends only 3 harmless bytes.
- When adding device-timeout knowledge, extend the threshold hints in
  `diag/report.py::_section_idle` rather than scattering constants.
