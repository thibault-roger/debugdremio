"""
Shared helpers for the diagnostic modules:

  - Config      : typed view over the DREMIO_* / probe env vars
  - get_logger  : timestamped logger that writes to both stderr and a per-module file
  - have_tool   : runtime detection of an external binary (traceroute, mtr, ss, ...)
  - can_sudo    : best-effort check for passwordless privilege (for tcpdump etc.)
  - out_dir     : resolve the shared run output directory

Everything is standard-library only so these helpers import cleanly even when the
infra has no third-party packages yet. `pyarrow` is imported lazily inside
flight_probe, never here.
"""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

@dataclass
class Config:
    host: str
    port: int
    user: str
    password: str
    tls: bool
    tls_insecure: bool
    sql: str
    iterations: int
    idle_steps: list[int] = field(default_factory=list)

    @property
    def scheme(self) -> str:
        return "grpc+tls" if self.tls else "grpc"

    @property
    def uri(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"

    def redacted(self) -> dict:
        """Config as a dict safe to log (password masked)."""
        return {
            "host": self.host,
            "port": self.port,
            "user": self.user,
            "password": "***" if self.password else "(empty)",
            "tls": self.tls,
            "tls_insecure": self.tls_insecure,
            "sql": self.sql or "(default long query)",
            "iterations": self.iterations,
            "idle_steps": self.idle_steps,
        }


# A query designed to keep Dremio busy server-side for a while with almost no data
# returned — this maximises the post-DoGet idle window where the middlebox drop bites,
# without transferring a large result. Overridable via DREMIO_SQL.
DEFAULT_PROBE_SQL = (
    "SELECT COUNT(*) AS n FROM ("
    "  SELECT t1.n FROM ("
    "    SELECT 1 AS n FROM (VALUES(1),(1),(1),(1),(1),(1),(1),(1),(1),(1)) AS a(x),"
    "                        (VALUES(1),(1),(1),(1),(1),(1),(1),(1),(1),(1)) AS b(x),"
    "                        (VALUES(1),(1),(1),(1),(1),(1),(1),(1),(1),(1)) AS c(x),"
    "                        (VALUES(1),(1),(1),(1),(1),(1),(1),(1),(1),(1)) AS d(x),"
    "                        (VALUES(1),(1),(1),(1),(1),(1),(1),(1),(1),(1)) AS e(x),"
    "                        (VALUES(1),(1),(1),(1),(1),(1),(1),(1),(1),(1)) AS f(x),"
    "                        (VALUES(1),(1),(1),(1),(1),(1),(1),(1),(1),(1)) AS g(x)"
    "  ) t1"
    ") t2"
)


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def load_config() -> Config:
    """Build Config from environment variables (populated by sourcing config.env)."""
    missing = [k for k in ("DREMIO_HOST", "DREMIO_USER", "DREMIO_PASSWORD")
               if not os.environ.get(k)]
    if missing:
        raise SystemExit(
            "Missing required env vars: " + ", ".join(missing) + "\n"
            "Copy config.env.example to config.env, fill it in, then run "
            "`bash run_diagnostics.sh` (which sources it)."
        )

    steps_raw = os.environ.get("IDLE_STEPS", "15,30,60,120,180,240,300,420,600,900")
    idle_steps = [int(s) for s in steps_raw.split(",") if s.strip()]

    return Config(
        host=os.environ["DREMIO_HOST"].strip(),
        port=int(os.environ.get("DREMIO_PORT", "32010")),
        user=os.environ["DREMIO_USER"],
        password=os.environ["DREMIO_PASSWORD"],
        tls=_env_bool("DREMIO_TLS", False),
        tls_insecure=_env_bool("DREMIO_TLS_INSECURE", False),
        sql=os.environ.get("DREMIO_SQL", "").strip(),
        iterations=int(os.environ.get("ITERATIONS", "5")),
        idle_steps=idle_steps,
    )


# ---------------------------------------------------------------------------
# Output directory
# ---------------------------------------------------------------------------

def new_run_dir(base: Path | None = None) -> Path:
    """Create and return out/<UTC-timestamp>/ for a fresh run."""
    base = base or (Path(__file__).resolve().parent.parent / "out")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run = base / stamp
    run.mkdir(parents=True, exist_ok=True)
    return run


def out_dir() -> Path:
    """Resolve the run dir chosen by the orchestrator (DIAG_OUT), or create one."""
    env = os.environ.get("DIAG_OUT")
    if env:
        p = Path(env)
        p.mkdir(parents=True, exist_ok=True)
        return p
    return new_run_dir()


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

def get_logger(name: str, run: Path | None = None) -> logging.Logger:
    """
    Logger that writes to stderr AND out/<run>/<name>.log with ISO-8601 UTC
    timestamps. Idempotent: repeated calls return the same configured logger.
    """
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger
    logger.setLevel(logging.DEBUG)
    logger.propagate = False

    fmt = logging.Formatter(
        fmt="%(asctime)s.%(msecs)03dZ %(levelname)-7s %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    # UTC timestamps
    fmt.converter = lambda *a: datetime.now(timezone.utc).timetuple()

    sh = logging.StreamHandler(sys.stderr)
    sh.setFormatter(fmt)
    logger.addHandler(sh)

    run = run or out_dir()
    fh = logging.FileHandler(run / f"{name}.log", encoding="utf-8")
    fh.setFormatter(fmt)
    logger.addHandler(fh)

    return logger


# ---------------------------------------------------------------------------
# Capability detection
# ---------------------------------------------------------------------------

def have_tool(name: str) -> bool:
    """True if `name` is an executable on PATH."""
    return shutil.which(name) is not None


def is_root() -> bool:
    try:
        return os.geteuid() == 0
    except AttributeError:  # non-POSIX
        return False


def can_sudo() -> bool:
    """Best-effort: can we sudo without a password prompt? Never blocks."""
    if is_root():
        return True
    if not have_tool("sudo"):
        return False
    try:
        r = subprocess.run(
            ["sudo", "-n", "true"],
            capture_output=True, timeout=5,
        )
        return r.returncode == 0
    except Exception:
        return False


def capability_matrix() -> dict[str, bool]:
    """Snapshot of which diagnostic facilities are usable in this environment."""
    return {
        "root": is_root(),
        "sudo_nopasswd": can_sudo(),
        "dig": have_tool("dig"),
        "getent": have_tool("getent"),
        "traceroute": have_tool("traceroute"),
        "tcptraceroute": have_tool("tcptraceroute"),
        "mtr": have_tool("mtr"),
        "tracepath": have_tool("tracepath"),
        "ping": have_tool("ping"),
        "ss": have_tool("ss"),
        "netstat": have_tool("netstat"),
        "ip": have_tool("ip"),
        "nc": have_tool("nc"),
        "tcpdump": have_tool("tcpdump"),
        "proc_net_tcp": Path("/proc/net/tcp").exists(),
    }
