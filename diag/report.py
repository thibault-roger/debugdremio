"""
Module F: aggregate the per-module JSON outputs of a run into a readable SUMMARY.md.

Reads whatever modules produced in the run directory (path_discovery.json,
idle_probe.json, flight_probe_*.json) and writes SUMMARY.md with the headline
findings and a remediation recommendation. Missing modules are simply skipped.

Run standalone:  DIAG_OUT=out/<timestamp> python -m diag.report
"""
from __future__ import annotations

import json
from pathlib import Path

from diag.common import get_logger, out_dir


def _load(run: Path, name: str) -> dict | None:
    p = run / name
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text())
    except json.JSONDecodeError:
        return None


def _section_path(d: dict) -> list[str]:
    out = ["## Network path", ""]
    out.append(f"- Host: `{d.get('host')}:{d.get('port')}` (TLS={d.get('tls')})")
    ips = d.get("resolved_ips") or []
    out.append(f"- Resolved IPs: {', '.join(f'`{i}`' for i in ips) or '(none)'}")
    if len(ips) > 1:
        out.append("  - ⚠️ Multiple IPs → load-balanced; the process may hit a different "
                   "backend each run, which fits a *random* failure.")
    for t in d.get("tcp_timing", []):
        if isinstance(t, dict):
            out.append(f"- TCP to `{t.get('ip')}`: {t.get('failures')}/{t.get('attempts')} "
                       f"failed, rtt avg={t.get('rtt_ms_avg')}ms")
    tls = d.get("tls")
    if isinstance(tls, dict) and tls:
        out.append(f"- TLS: {tls.get('protocol')} / {tls.get('cipher')}; "
                   f"error={tls.get('error', 'none')}")
    out.append("")
    out.append("_See `path_discovery.log`, `path_discovery_tools.log` for traceroute/mtr._")
    out.append("")
    return out


def _section_idle(d: dict) -> list[str]:
    out = ["## Idle-timeout bisection (the decisive test)", ""]
    off = d.get("keepalive_off", {})
    on = d.get("keepalive_on", {})
    how = d.get("death_outcome")
    out.append(f"- Keepalive OFF: connection died after **{off.get('death_at_s')}s** idle"
               + (f" via **{how}**" if how else ""))
    out.append(f"- Keepalive ON:  connection died after **{on.get('death_at_s')}s** idle "
               f"(None = survived to {d.get('max_idle_tested_s')}s)")
    out.append("")
    if how == "FIN":
        out.append("> Note: a **FIN** is a *graceful* close by the peer → an application/L7 "
                   "idle timeout (Dremio front-end or proxy), **not** a firewall/conntrack "
                   "drop. This sweep toggles **TCP** keepalives, which don't affect an L7 "
                   "timer — the real test of a fix is `flight_probe` with gRPC keepalives. "
                   "Also, the bare-socket probe can be closed just for not completing the "
                   "HTTP/2 handshake, so treat the exact threshold as a hint.")
        out.append("")
    out.append(f"**Verdict:** {d.get('verdict')}")
    out.append("")
    # Map the threshold to well-known device defaults (only meaningful for RST/silent
    # drops — a quick FIN is an app/proxy close, handled by the note above).
    death = off.get("death_at_s")
    if death and how != "FIN":
        hints = []
        if 330 <= death <= 360:
            hints.append("~350s matches AWS NLB / NAT Gateway idle timeout")
        if 230 <= death <= 250:
            hints.append("~240s (4 min) matches the Azure Load Balancer default")
        if 290 <= death <= 310:
            hints.append("~300s (5 min) matches F5 BIG-IP and many corporate firewalls")
        if 55 <= death <= 65:
            hints.append("~60s is a short NAT/conntrack UDP-style timeout — aggressive device")
        if hints:
            out.append("Threshold hints: " + "; ".join(hints) + ".")
            out.append("")
    return out


def _section_flight(run: Path) -> list[str]:
    out = ["## Flight query reproduction", ""]
    any_found = False
    for suffix, label in (("off", "keepalive OFF (reproduce)"),
                          ("on", "keepalive ON (test fix)")):
        d = _load(run, f"flight_probe_keepalive_{suffix}.json")
        if not d:
            continue
        any_found = True
        out.append(f"- **{label}**: {d.get('failures')}/{d.get('iterations')} failed "
                   f"({100 * (d.get('failure_rate') or 0):.0f}%), "
                   f"modes={d.get('failure_modes') or 'none'}")
        out.append(f"  - query launched on Dremio in {d.get('query_launched_count')}/"
                   f"{d.get('iterations')} attempts; failures were "
                   f"**{d.get('fail_mid_query')} mid-query** (launched then dropped) and "
                   f"{d.get('fail_pre_submit')} before submission "
                   f"(fail phases: {d.get('fail_phases') or 'none'})")
        if d.get("fail_mid_query"):
            out.append("  - ✅ mid-query drops reproduce the reported symptom (close while "
                       "Dremio is executing the query)")
        elif d.get("fail_pre_submit"):
            out.append("  - ⚠️ failures occurred before the query reached Dremio — these are "
                       "connect/auth issues, not the mid-query drop")
    if not any_found:
        out.append("_No flight probe output found._")
    else:
        out.append("")
        out.append("_Per-attempt lifecycle timings and errors in `results.csv` and "
                   "`flight_probe_*.log`. The `do_get_s`→`first_batch_s` gap is the idle "
                   "compute window where the drop lands._")
    out.append("")
    return out


def _recommendation(idle: dict | None, run: Path) -> list[str]:
    out = ["## Recommendation", ""]
    off_death = (idle or {}).get("keepalive_off", {}).get("death_at_s")
    on_death = (idle or {}).get("keepalive_on", {}).get("death_at_s")

    flight_off = _load(run, "flight_probe_keepalive_off.json")
    flight_on = _load(run, "flight_probe_keepalive_on.json")

    if off_death and not on_death:
        out.append(f"1. **Enable keepalives.** The path drops connections idle for "
                   f"~{off_death}s, but they survive with keepalives. In the client set "
                   f"gRPC options `grpc.keepalive_time_ms=30000`, "
                   f"`grpc.keepalive_permit_without_calls=1`, "
                   f"`grpc.http2.max_pings_without_data=0` (see `flight_probe.py`).")
        out.append(f"2. Ask the network team to confirm/raise the idle timeout on the "
                   f"device at ~{off_death}s (firewall/NAT/LB).")
    elif off_death and on_death:
        out.append(f"1. Keepalives alone are **not enough** (died at {on_death}s even with "
                   f"them). The device likely caps absolute connection age or ignores "
                   f"keepalive pings. Raise the device timeout, enable server-side keepalive "
                   f"on Dremio's Flight endpoint, or split the query so no single stream "
                   f"idles past the limit.")
    else:
        out.append("1. Idle bisection did not trigger a drop in the tested window. Re-run "
                   "with larger `IDLE_STEPS` (e.g. add 1200,1800,3600) and more `ITERATIONS`.")

    if flight_off and flight_on and flight_off.get("failure_rate", 0) > (flight_on.get("failure_rate", 0)):
        out.append(f"2. Confirmed end-to-end: real query failure rate dropped from "
                   f"{100*flight_off['failure_rate']:.0f}% (keepalive off) to "
                   f"{100*flight_on['failure_rate']:.0f}% (keepalive on).")

    out.append("")
    out.append("If a pcap was captured (`dremio.pcap`), confirm the origin of the reset: "
               "a FIN/RST whose IP TTL differs from the flow's SYN was injected by a "
               "middlebox, not by Dremio.")
    out.append("")
    return out


def build(run: Path, log) -> Path:
    path = _load(run, "path_discovery.json")
    idle = _load(run, "idle_probe.json")

    lines = [f"# Dremio connection-drop diagnosis — {run.name}", ""]
    lines += ["This run probed the network path, the idle-timeout behaviour, and the real "
              "Flight query to locate where and why the connection is closed mid-query.", ""]
    if path:
        lines += _section_path(path)
    if idle:
        lines += _section_idle(idle)
    lines += _section_flight(run)
    lines += _recommendation(idle, run)

    out_file = run / "SUMMARY.md"
    out_file.write_text("\n".join(lines))
    log.info("wrote %s", out_file)
    return out_file


def main() -> None:
    run = out_dir()
    log = get_logger("report", run)
    build(run, log)


if __name__ == "__main__":
    main()
