#!/usr/bin/env bash
# Module E: optional packet capture around the Flight probe.
#
# A pcap is the ground truth for "where is it terminated": it shows which side
# sent FIN/RST, and — crucially — whether an RST's IP TTL matches the rest of the
# flow. A reset with a different TTL was injected by a middlebox, not by Dremio.
#
# Needs tcpdump + privilege. If either is missing this exits 0 with a clear note
# so the orchestrator can carry on.
#
# Usage:
#   scripts/capture.sh start    # begins capture in the background, writes a pidfile
#   scripts/capture.sh stop     # stops the capture started above
set -u

HOST="${DREMIO_HOST:?set DREMIO_HOST}"
PORT="${DREMIO_PORT:-32010}"
OUT="${DIAG_OUT:-./out}"
mkdir -p "$OUT"
PCAP="$OUT/dremio.pcap"
PIDFILE="$OUT/.tcpdump.pid"
LOG="$OUT/capture.log"

log() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*" | tee -a "$LOG"; }

# Resolve to an IP so the bpf filter matches regardless of DNS fan-out.
IP="$(getent hosts "$HOST" 2>/dev/null | awk '{print $1; exit}')"
[ -z "$IP" ] && IP="$HOST"

SUDO=""
if [ "$(id -u)" != "0" ]; then
  if command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
    SUDO="sudo -n"
  fi
fi

case "${1:-}" in
  start)
    if ! command -v tcpdump >/dev/null 2>&1; then
      log "SKIP capture: tcpdump not installed"
      exit 0
    fi
    if [ "$(id -u)" != "0" ] && [ -z "$SUDO" ]; then
      log "SKIP capture: tcpdump needs root and passwordless sudo is unavailable"
      exit 0
    fi
    log "starting tcpdump on host $IP port $PORT -> $PCAP"
    # -n no DNS, -w write pcap, capture both directions on the port.
    $SUDO tcpdump -n -w "$PCAP" "host $IP and port $PORT" >>"$LOG" 2>&1 &
    echo $! > "$PIDFILE"
    log "tcpdump pid $(cat "$PIDFILE")"
    ;;
  stop)
    if [ -f "$PIDFILE" ]; then
      PID="$(cat "$PIDFILE")"
      log "stopping tcpdump pid $PID"
      $SUDO kill "$PID" >>"$LOG" 2>&1 || true
      rm -f "$PIDFILE"
      log "capture saved to $PCAP"
      log "read it offline with:  tcpdump -n -r $PCAP 'tcp[tcpflags] & (tcp-rst|tcp-fin) != 0'"
      log "a RST whose IP TTL differs from the SYN/data TTL was injected by a middlebox"
    else
      log "no capture pidfile ($PIDFILE); nothing to stop"
    fi
    ;;
  *)
    echo "usage: $0 {start|stop}" >&2
    exit 2
    ;;
esac
