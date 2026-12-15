"""
Module C: watch what the OS sees for the Dremio connection while a query runs.

flight_probe starts a SocketMonitor in a background thread before each query. It
snapshots the kernel's view of connections to the Dremio IP:port a few times a
second and records the moment the socket leaves ESTABLISHED — i.e. exactly when,
relative to the query lifecycle, the connection dies, plus retransmit/RTT signals.

Prefers `ss -tin` (rich: rtt, cwnd, retransmits, send/recv queues). Falls back to
parsing /proc/net/tcp. If neither is available it degrades to a no-op that just
records that monitoring was unavailable.

Not meant to be run standalone, but can be:
    python -m diag.socket_monitor <dest_ip> <dest_port>
"""
from __future__ import annotations

import shutil
import subprocess
import threading
import time
from pathlib import Path

# TCP states as reported in /proc/net/tcp (hex)
_PROC_STATES = {
    "01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
    "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
    "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING",
}


def _hex_to_ip_port(hexaddr: str) -> tuple[str, int]:
    """Convert a /proc/net/tcp 'IP:PORT' hex token to dotted IP + int port."""
    ip_hex, port_hex = hexaddr.split(":")
    port = int(port_hex, 16)
    # /proc stores the IPv4 little-endian
    octets = [ip_hex[i:i + 2] for i in range(0, 8, 2)]
    ip = ".".join(str(int(o, 16)) for o in reversed(octets))
    return ip, port


class SocketMonitor:
    def __init__(self, dest_ip: str, dest_port: int, log, interval: float = 0.5):
        self.dest_ip = dest_ip
        self.dest_port = dest_port
        self.log = log
        self.interval = interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.samples: list[dict] = []
        self._method = self._pick_method()

    def _pick_method(self) -> str:
        if shutil.which("ss"):
            return "ss"
        if Path("/proc/net/tcp").exists():
            return "proc"
        if shutil.which("netstat"):
            return "netstat"
        return "none"

    # -- collectors -----------------------------------------------------------

    def _sample_ss(self) -> list[str]:
        try:
            r = subprocess.run(
                ["ss", "-tin", "dst", self.dest_ip, "dport", f"= :{self.dest_port}"],
                capture_output=True, text=True, timeout=5,
            )
            lines = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
            # Drop the header; keep connection rows (state + metrics folded together).
            return [ln for ln in lines if not ln.startswith("State")]
        except Exception as e:  # noqa: BLE001 - monitoring must never crash the probe
            self.log.debug("ss sample failed: %s", e)
            return []

    def _sample_proc(self) -> list[str]:
        rows = []
        try:
            for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
                parts = line.split()
                if len(parts) < 4:
                    continue
                rip, rport = _hex_to_ip_port(parts[2])
                if rip == self.dest_ip and rport == self.dest_port:
                    state = _PROC_STATES.get(parts[3].upper(), parts[3])
                    rows.append(f"state={state} local={_hex_to_ip_port(parts[1])}")
        except Exception as e:  # noqa: BLE001
            self.log.debug("/proc/net/tcp sample failed: %s", e)
        return rows

    def _sample_netstat(self) -> list[str]:
        try:
            r = subprocess.run(["netstat", "-tn"], capture_output=True, text=True, timeout=5)
            needle = f"{self.dest_ip}:{self.dest_port}"
            return [ln.strip() for ln in r.stdout.splitlines() if needle in ln]
        except Exception as e:  # noqa: BLE001
            self.log.debug("netstat sample failed: %s", e)
            return []

    def _sample(self) -> list[str]:
        return {
            "ss": self._sample_ss,
            "proc": self._sample_proc,
            "netstat": self._sample_netstat,
            "none": lambda: [],
        }[self._method]()

    # -- lifecycle ------------------------------------------------------------

    def _loop(self) -> None:
        last_seen = False
        while not self._stop.is_set():
            rows = self._sample()
            ts = time.monotonic()
            present = len(rows) > 0
            established = any("ESTAB" in r for r in rows)
            self.samples.append({"t": ts, "present": present, "rows": rows})

            # Log transitions only, to keep the noise down.
            if present and not last_seen:
                self.log.info("[socket] connection to %s:%d now visible: %s",
                              self.dest_ip, self.dest_port, rows)
            elif not present and last_seen:
                self.log.warning("[socket] connection to %s:%d DISAPPEARED from kernel "
                                 "table (dropped/closed)", self.dest_ip, self.dest_port)
            elif present and not established:
                self.log.warning("[socket] connection to %s:%d no longer ESTABLISHED: %s",
                                  self.dest_ip, self.dest_port, rows)
            last_seen = present
            self._stop.wait(self.interval)

    def start(self) -> "SocketMonitor":
        if self._method == "none":
            self.log.info("[socket] no ss/proc/netstat available — socket monitoring off")
            return self
        self.log.info("[socket] monitoring %s:%d via %s", self.dest_ip, self.dest_port,
                      self._method)
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> list[dict]:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
        return self.samples


def main() -> None:
    import sys
    from diag.common import get_logger, out_dir
    ip, port = sys.argv[1], int(sys.argv[2])
    log = get_logger("socket_monitor", out_dir())
    mon = SocketMonitor(ip, port, log).start()
    try:
        time.sleep(float(sys.argv[3]) if len(sys.argv) > 3 else 30)
    finally:
        mon.stop()


if __name__ == "__main__":
    main()
