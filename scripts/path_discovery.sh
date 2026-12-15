#!/usr/bin/env bash
# Module A (bash side): external-tool network path tracing to Dremio.
#
# ICMP is usually blocked on corporate paths, so TCP-SYN based tracing to the
# actual Flight SQL port is what reveals the real route and the hop where a
# firewall/NAT sits. Every tool is optional: if a binary is missing we log it
# and move on, so this runs anywhere.
#
# Reads DREMIO_HOST / DREMIO_PORT from the environment (sourced from config.env
# by run_diagnostics.sh). Writes to $DIAG_OUT/path_discovery_tools.log.
set -u

HOST="${DREMIO_HOST:?set DREMIO_HOST}"
PORT="${DREMIO_PORT:-32010}"
OUT="${DIAG_OUT:-./out}"
mkdir -p "$OUT"
LOG="$OUT/path_discovery_tools.log"

log()  { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*" | tee -a "$LOG"; }
have() { command -v "$1" >/dev/null 2>&1; }
# Run a command, teeing stdout+stderr into the log, announcing skips.
run()  {
  local desc="$1"; shift
  if have "$1"; then
    log "--- $desc: $* ---"
    "$@" >>"$LOG" 2>&1
    log "--- end $desc (exit $?) ---"
  else
    log "SKIP $desc: '$1' not found on PATH"
  fi
}

log "===== external path discovery for ${HOST}:${PORT} ====="

# DNS
if have dig; then
  run "dig A" dig +noall +answer "$HOST" A
  run "dig AAAA" dig +noall +answer "$HOST" AAAA
elif have getent; then
  run "getent hosts" getent hosts "$HOST"
elif have nslookup; then
  run "nslookup" nslookup "$HOST"
else
  log "SKIP DNS: no dig/getent/nslookup"
fi

# Local routing / interface
run "ip route get" ip route get "$HOST"
run "ip addr" ip -brief addr

# TCP path trace to the service port (preferred: reveals firewall hops).
if have tcptraceroute; then
  run "tcptraceroute" tcptraceroute "$HOST" "$PORT"
elif have traceroute; then
  # -T = TCP SYN, -p = destination port. Needs privilege on some systems;
  # if it fails we still captured the error for the record.
  run "traceroute -T" traceroute -T -p "$PORT" -w 2 -q 1 -m 30 "$HOST"
else
  log "SKIP TCP traceroute: no tcptraceroute/traceroute"
fi

# Per-hop loss & latency over several cycles — shows a flaky hop.
if have mtr; then
  run "mtr --tcp" mtr --tcp --port "$PORT" --report --report-cycles 10 --no-dns "$HOST"
else
  log "SKIP mtr: not found"
fi

# Path MTU discovery — a PMTU blackhole silently drops the large Arrow batches.
if have tracepath; then
  run "tracepath" tracepath -p "$PORT" "$HOST"
elif have ping; then
  # DF-bit sweep: largest payload that passes tells us the path MTU.
  log "--- ping DF-bit MTU sweep ---"
  for sz in 1472 1452 1400 1300 1200; do
    if ping -c 1 -W 2 -M do -s "$sz" "$HOST" >>"$LOG" 2>&1; then
      log "MTU probe payload ${sz}B: OK"
    else
      log "MTU probe payload ${sz}B: dropped (fragmentation needed above this)"
    fi
  done
else
  log "SKIP MTU probe: no tracepath/ping"
fi

log "===== external path discovery done -> $LOG ====="
