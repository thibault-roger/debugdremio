#!/usr/bin/env bash
# Dremio Flight SQL connection-drop diagnostics — single entrypoint.
#
# Sources config.env, creates a timestamped out/ dir, prints what tooling is
# available, then runs the modules and aggregates SUMMARY.md.
#
#   bash run_diagnostics.sh                      # full run
#   bash run_diagnostics.sh --iterations 10      # more flight reproductions
#   bash run_diagnostics.sh --only idle          # just the idle bisection
#   bash run_diagnostics.sh --only path,flight   # a subset
#
# Modules: path, idle, flight, report (report always runs last unless excluded).
set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

ONLY="all"
EXTRA_ITER=""

while [ $# -gt 0 ]; do
  case "$1" in
    --iterations) EXTRA_ITER="$2"; shift 2 ;;
    --only)       ONLY="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

# --- config ---------------------------------------------------------------
if [ -f config.env ]; then
  set -a; . ./config.env; set +a
else
  echo "ERROR: config.env not found. Copy config.env.example to config.env and fill it in." >&2
  exit 1
fi
[ -n "$EXTRA_ITER" ] && export ITERATIONS="$EXTRA_ITER"

: "${DREMIO_HOST:?set DREMIO_HOST in config.env}"
export DREMIO_PORT="${DREMIO_PORT:-32010}"

# --- python interpreter ----------------------------------------------------
PY="${PYTHON:-python3}"
command -v "$PY" >/dev/null 2>&1 || PY="python"
export PYTHONPATH="$HERE:${PYTHONPATH:-}"
export PYTHONUNBUFFERED=1

# --- run dir ---------------------------------------------------------------
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
export DIAG_OUT="$HERE/out/$STAMP"
mkdir -p "$DIAG_OUT"
echo "Output directory: $DIAG_OUT"

wants() { case ",$ONLY," in *",all,"*) return 0 ;; *",$1,"*) return 0 ;; *) return 1 ;; esac; }

# --- capability matrix -----------------------------------------------------
echo "== Capability matrix =="
"$PY" -c 'import json,diag.common as c; print(json.dumps(c.capability_matrix(), indent=2))' \
  | tee "$DIAG_OUT/capabilities.json"

# --- modules ---------------------------------------------------------------
if wants path; then
  echo "== [path] network path discovery =="
  "$PY" -m diag.path_discovery || echo "path_discovery (python) exited non-zero"
  bash scripts/path_discovery.sh || echo "path_discovery (bash) exited non-zero"
fi

if wants idle; then
  echo "== [idle] idle-timeout bisection (this can take a while) =="
  "$PY" -m diag.idle_probe || echo "idle_probe exited non-zero"
fi

if wants flight; then
  echo "== [flight] query reproduction =="
  bash scripts/capture.sh start || true
  echo "-- keepalive OFF (reproduce the bug) --"
  "$PY" -m diag.flight_probe || echo "flight_probe (off) exited non-zero"
  echo "-- keepalive ON (test the fix) --"
  "$PY" -m diag.flight_probe --keepalive || echo "flight_probe (on) exited non-zero"
  bash scripts/capture.sh stop || true
fi

if wants report; then
  echo "== [report] building SUMMARY.md =="
  "$PY" -m diag.report || echo "report exited non-zero"
fi

echo
echo "Done. Review:"
echo "  $DIAG_OUT/SUMMARY.md"
echo "  $DIAG_OUT/*.log   (per-module detail)"
echo "  $DIAG_OUT/results.csv   (per-attempt flight outcomes)"
