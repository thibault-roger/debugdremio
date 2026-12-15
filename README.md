# debugdremio

Diagnostic toolkit for a **silent, random failure** of SQL queries to Dremio over
**Arrow Flight SQL**.

## The bug

A process submits a SQL query to Dremio via Arrow Flight. It fails **silently and at
random**. On the Dremio side, the server sees the **connection closed while the query is
still executing**.

That signature points to a **middlebox idle-timeout drop**. Arrow Flight runs over a
gRPC/HTTP2 stream. After the client calls `DoGet`, the stream carries no bytes while
Dremio computes the result. A stateful device on the path (firewall, NAT gateway, load
balancer) treats that quiet connection as idle and, once past its timeout, evicts its
state or injects a reset — so a long compute "hangs up on itself." The failure looks
random because it only triggers when the compute window exceeds the device's threshold.

This toolkit doesn't fix the query — it **locates where the connection dies and proves
why**, then tells you the fix.

## What it does

| Module | File | Finds |
| --- | --- | --- |
| Path discovery | `diag/path_discovery.py`, `scripts/path_discovery.sh` | The route to Dremio: DNS/LB fan-out, TCP reachability, TLS termination, TCP traceroute + `mtr` per-hop loss, path MTU. |
| **Idle bisection** | `diag/idle_probe.py` | **The decisive test.** Holds an idle connection open for growing durations and finds the exact idle time at which it dies — with keepalives off vs on. |
| Socket monitor | `diag/socket_monitor.py` | When, relative to the query, the kernel's connection leaves `ESTABLISHED`. |
| Flight reproduction | `diag/flight_probe.py` | Reruns the real query N times with full lifecycle timing and captures the exact gRPC failure; A/B tests keepalives. |
| Capture | `scripts/capture.sh` | (If privileged) a pcap proving which side sent FIN/RST. |
| Report | `diag/report.py` | Aggregates everything into `SUMMARY.md` with a remediation. |

Every module **detects the tools it needs at runtime and skips gracefully** if they are
missing — it runs whether or not you have root, `tcpdump`, `mtr`, etc.

## Usage

```bash
pip install -r requirements.txt
cp config.env.example config.env     # then fill in host/port/user/password
bash run_diagnostics.sh              # full run
```

Useful flags:

```bash
bash run_diagnostics.sh --iterations 20     # more reproductions (failure is random)
bash run_diagnostics.sh --only idle         # just the idle bisection
bash run_diagnostics.sh --only path,flight  # a subset
```

Results land in `out/<UTC-timestamp>/`:

- `SUMMARY.md` — headline findings + recommendation (start here)
- `*.log` — per-module detail (incl. gRPC wire trace in `flight_probe.log`)
- `results.csv` — per-attempt flight outcomes (duration, do_get→first-batch gap, error)
- `idle_probe.json`, `path_discovery.json`, `flight_probe_*.json`
- `dremio.pcap` — if packet capture was possible

## Expected failure signature

If this is the middlebox idle-timeout drop we suspect, the run should look like this.
Match your output against it before diving into the detail logs:

- **Flight probe** — `query_launched = yes` on most attempts (Dremio accepted and started
  executing), then a subset fail **mid-query**: `phase = streaming`, failing after the
  `do_get` mark with a large `do_get_s → first_batch_s` gap, error mode
  `FlightUnavailableError` / `FlightTimedOutError` / `FlightInternalError` with a gRPC
  status like `UNAVAILABLE` or a stream-closed/`RST_STREAM` detail. The failure rate is
  **non-zero but not 100%** (it only bites when the compute window exceeds the threshold)
  — that is the "random" you observed. Failures with `query_launched = no` are *not* this
  bug (they are connect/auth problems).
- **Socket monitor** — the connection leaves `ESTABLISHED` / disappears from the kernel
  table at roughly the same offset the query fails, well before any result arrives.
- **Idle bisection** — connection **dies after ~N s idle with keepalive OFF** (typically
  ~300–350 s) but **survives to the max tested idle with keepalive ON**. This is the
  decisive, Dremio-independent confirmation.
- **Capture** (if available) — a `FIN`/`RST` on the flow whose IP TTL differs from the
  connection's `SYN`, i.e. injected by a middlebox rather than sent by Dremio.
- **Correlation** — the idle-death threshold from the bisection ≈ the elapsed time at
  which long queries fail in the flight probe.

If instead the idle bisection shows **no death up to the max idle**, or failures happen
with `query_launched = no`, or the connection dies **even with keepalives ON**, the cause
is something other than a simple idle-timeout middlebox — see *Reading the result* below.

## Reading the result

The headline is in the idle bisection verdict:

- **Dies at ~Ns without keepalives, survives with them** → an idle-timeout middlebox is
  the cause. Fix: enable gRPC keepalives in the client
  (`grpc.keepalive_time_ms=30000`, `grpc.keepalive_permit_without_calls=1`,
  `grpc.http2.max_pings_without_data=0`) and/or have the network team raise the device
  timeout. Common thresholds: ~350s = AWS NLB/NAT GW, ~240s = Azure LB, ~300s = F5 /
  many corporate firewalls.
- **Dies even with keepalives** → the device caps absolute connection age or ignores
  keepalive pings: raise its timeout, enable server-side keepalive, or chunk the query.

## Running in the air-tight infra

The code is meant to be pushed to GitHub and pulled into an environment where only
`python` and `bash` can be launched. It has no network dependencies beyond
`pip install -r requirements.txt` (just `pyarrow`), reads all config from `config.env`
(which is git-ignored and never logged), and never hardcodes credentials.
