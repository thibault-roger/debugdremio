"""
Module B: idle-timeout bisection — the decisive test for this bug.

Hypothesis: a stateful device on the path (firewall / NAT gateway / load balancer)
drops the connection once it has been idle longer than some threshold. During a long
Dremio query the Flight stream is idle after DoGet while the server computes, so the
drop lands mid-query and looks random.

This probe isolates that behaviour from Dremio entirely: it opens a plain TCP (or TLS)
connection to host:port, holds it IDLE for increasing durations, and after each wait
checks whether the connection still works. It runs the sweep twice:

  * keepalive OFF — reproduces the failing condition; finds the death threshold
  * keepalive ON  — same idles but with TCP keepalives trickling packets; if the
                    connection now survives, keepalives are the fix

Liveness after an idle wait is decided by:
  1. a passive check (did the peer send us FIN or RST while we waited?), then
  2. an active probe: send a few bytes and see if ANYTHING comes back. A healthy
     path gets a reaction from the server (it closes our bogus stream); a path whose
     connection was silently evicted gives nothing — on Linux we confirm via TCP_INFO
     (climbing retransmits / non-ESTABLISHED state).

Run standalone:  python -m diag.idle_probe
"""
from __future__ import annotations

import errno
import json
import select
import socket
import ssl
import time

from diag.common import Config, get_logger, load_config, out_dir

# Outcome labels
ALIVE = "ALIVE"
RST = "RST"
FIN = "FIN"
SILENT_DROP = "SILENT_DROP"
INCONCLUSIVE = "INCONCLUSIVE"

PROBE_TIMEOUT = 10.0  # seconds to wait for a reaction to the active probe


def _read_tcp_info(sock: socket.socket) -> dict | None:
    """Best-effort Linux TCP_INFO: state + retransmit counters. None elsewhere."""
    if not hasattr(socket, "TCP_INFO"):
        return None
    try:
        raw = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 160)
    except OSError:
        return None
    if len(raw) < 32:
        return None
    # struct tcp_info: first byte tcpi_state, then ca_state/retransmits/probes/backoff...
    state = raw[0]
    retransmits = raw[2]
    # tcpi_total_retrans is a uint32 further in; offset is kernel-version dependent,
    # so we rely on the early single-byte counters which are stable.
    states = {1: "ESTABLISHED", 2: "SYN_SENT", 3: "SYN_RECV", 4: "FIN_WAIT1",
              5: "FIN_WAIT2", 6: "TIME_WAIT", 7: "CLOSE", 8: "CLOSE_WAIT",
              9: "LAST_ACK", 10: "LISTEN", 11: "CLOSING"}
    return {"state": states.get(state, str(state)), "retransmits": retransmits}


def _connect(cfg: Config, keepalive: bool, log) -> socket.socket:
    """Open a TCP (optionally TLS) connection with keepalive configured as asked."""
    raw = socket.create_connection((cfg.host, cfg.port), timeout=15)

    if keepalive:
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        # Probe aggressively so the middlebox sees traffic well inside any timeout.
        for opt, val in (("TCP_KEEPIDLE", 15), ("TCP_KEEPINTVL", 15), ("TCP_KEEPCNT", 4)):
            if hasattr(socket, opt):
                raw.setsockopt(socket.IPPROTO_TCP, getattr(socket, opt), val)
        log.debug("keepalive enabled (idle=15s intvl=15s cnt=4)")

    if cfg.tls:
        ctx = ssl.create_default_context()
        if cfg.tls_insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        raw = ctx.wrap_socket(raw, server_hostname=cfg.host)
    return raw


def _liveness(sock: socket.socket, log) -> str:
    """Classify the connection state after an idle wait."""
    # 1) Passive: did the peer already send FIN/RST?
    try:
        r, _, _ = select.select([sock], [], [], 0)
        if r:
            try:
                data = sock.recv(4096)
                if data == b"":
                    return FIN
                log.debug("passive recv got %d bytes (server reaction)", len(data))
                return ALIVE
            except OSError as e:
                if e.errno in (errno.ECONNRESET, errno.EPIPE):
                    return RST
                log.debug("passive recv error: %s", e)
    except OSError as e:
        log.debug("select error: %s", e)

    # 2) Active: poke the connection and wait for any reaction.
    try:
        sock.sendall(b"\x00\x00\x00")  # harmless garbage; healthy server will react
    except OSError as e:
        if e.errno in (errno.ECONNRESET, errno.EPIPE):
            return RST
        log.debug("probe send error: %s", e)

    sock.settimeout(PROBE_TIMEOUT)
    try:
        data = sock.recv(4096)
        return FIN if data == b"" else ALIVE
    except socket.timeout:
        info = _read_tcp_info(sock)
        if info and (info["state"] != "ESTABLISHED" or info["retransmits"] > 0):
            log.debug("probe timed out; TCP_INFO=%s -> silent drop", info)
            return SILENT_DROP
        log.debug("probe timed out; TCP_INFO=%s", info)
        return INCONCLUSIVE
    except OSError as e:
        if e.errno in (errno.ECONNRESET, errno.EPIPE):
            return RST
        log.debug("probe recv error: %s", e)
        return INCONCLUSIVE


def sweep(cfg: Config, keepalive: bool, log, stop_at_death: bool) -> dict:
    label = "keepalive=ON" if keepalive else "keepalive=OFF"
    log.info("=== idle sweep (%s) to %s:%d ===", label, cfg.host, cfg.port)
    steps = []
    death_at = None

    for t in cfg.idle_steps:
        try:
            sock = _connect(cfg, keepalive, log)
        except OSError as e:
            log.error("could not open connection for %ds step: %s", t, e)
            steps.append({"idle_s": t, "outcome": "CONNECT_FAILED", "detail": str(e)})
            break

        log.info("holding idle for %ds (%s)...", t, label)
        time.sleep(t)
        outcome = _liveness(sock, log)
        info = _read_tcp_info(sock)
        try:
            sock.close()
        except OSError:
            pass

        steps.append({"idle_s": t, "outcome": outcome, "tcp_info": info})
        dead = outcome in (RST, FIN, SILENT_DROP)
        level = log.warning if dead else log.info
        level("idle %4ds -> %s %s", t, outcome, info or "")

        if dead and death_at is None:
            death_at = t
            if stop_at_death:
                log.warning("connection died after %ds idle (%s); stopping this sweep",
                            t, label)
                break

    return {"keepalive": keepalive, "death_at_s": death_at, "steps": steps}


def _unreachable(sweep_result: dict) -> bool:
    """True if we never even established a connection (reachability problem)."""
    steps = sweep_result.get("steps", [])
    return bool(steps) and all(s["outcome"] == "CONNECT_FAILED" for s in steps)


def _death_outcome(sweep_result: dict) -> str | None:
    """The outcome label (RST/FIN/SILENT_DROP) of the first step that died."""
    for s in sweep_result.get("steps", []):
        if s["outcome"] in (RST, FIN, SILENT_DROP):
            return s["outcome"]
    return None


def run(cfg: Config, log) -> dict:
    off = sweep(cfg, keepalive=False, log=log, stop_at_death=True)
    on = sweep(cfg, keepalive=True, log=log, stop_at_death=False)

    off_death, on_death = off["death_at_s"], on["death_at_s"]
    how = _death_outcome(off)

    # Caveat the probe is honest about: it uses a BARE TCP socket (plus TLS if
    # configured) and never completes the HTTP/2 handshake, so a graceful FIN may be
    # the server/proxy closing an un-negotiated connection rather than the drop that
    # hits an established, mid-compute Flight stream. And this sweep toggles *TCP*
    # keepalives, which do NOT reset an L7 proxy's idle timer — only the gRPC/HTTP2
    # keepalives in flight_probe do. So interpret accordingly.
    verdict = "inconclusive"
    if _unreachable(off):
        verdict = (f"Could not establish any TCP connection to {cfg.host}:{cfg.port} "
                   f"(connection refused/unreachable) — fix basic reachability first.")
    elif off_death is not None and how == FIN:
        verdict = (
            f"The PEER gracefully closed (FIN) the idle connection after ~{off_death}s "
            f"— this is an APPLICATION/L7 idle timeout (Dremio serving front-end or a "
            f"proxy such as envoy), not a network firewall/conntrack drop. "
            + ("It still closed WITH TCP keepalives on, which is expected: TCP "
               "keepalives are invisible to an L7 idle timer. "
               if on_death is not None else
               "With TCP keepalives it survived, but that is weak evidence here. ")
            + "CONFIRM with flight_probe on a long query (>60s): gRPC/HTTP2 keepalives "
              "there CAN reset an L7 timer. If the real stream also dies ~"
              f"{off_death}s, the fix is server/proxy-side (raise stream idle timeout / "
              "Dremio Flight server keepalive), not client TCP keepalives. "
              "Also note a bare-socket probe can be closed just for not completing the "
              "HTTP/2 handshake, so treat the exact threshold as a hint.")
    elif off_death is not None and on_death is None:
        verdict = (f"Connection dies ({how}) after ~{off_death}s idle without keepalives "
                   f"but SURVIVES with TCP keepalives -> a network idle-timeout middlebox "
                   f"(firewall/NAT/LB) is the cause; enabling keepalives is the fix.")
    elif off_death is not None and on_death is not None:
        verdict = (f"Connection dies ({how}) after ~{off_death}s idle even WITH keepalives "
                   f"(died at {on_death}s) -> the device ignores TCP keepalives or caps "
                   f"absolute connection age; test gRPC keepalives via flight_probe, raise "
                   f"the device/proxy timeout, or chunk the query.")
    else:  # off_death is None
        verdict = (f"No idle death up to {max(cfg.idle_steps)}s without keepalives -> the "
                   f"window may be too short, or the drop only hits an active Flight stream; "
                   f"rely on flight_probe with a long query.")
    log.info("VERDICT: %s", verdict)

    return {"keepalive_off": off, "keepalive_on": on, "verdict": verdict,
            "death_outcome": how, "max_idle_tested_s": max(cfg.idle_steps)}


def main() -> None:
    cfg = load_config()
    run_dir = out_dir()
    log = get_logger("idle_probe", run_dir)
    report = run(cfg, log)
    (run_dir / "idle_probe.json").write_text(json.dumps(report, indent=2, default=str))
    log.info("wrote idle_probe.json")


if __name__ == "__main__":
    main()
