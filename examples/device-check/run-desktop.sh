#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
log=$(mktemp)
set -m

stop() {
  if [[ -r /proc/$pid/winpid ]]; then
    taskkill //F //T //PID "$(cat "/proc/$pid/winpid")" > /dev/null 2>&1 || true
  else
    kill -- "-$pid" 2> /dev/null || true
  fi
  wait "$pid" 2> /dev/null || true
}

for phase in 1 2; do
  : > "$log"
  nsh run > "$log" 2>&1 &
  pid=$!
  for _ in $(seq 900); do
    if grep -qE "SMOKE (PHASE $phase DONE|FAIL)" "$log"; then break; fi
    if ! kill -0 "$pid" 2> /dev/null; then break; fi
    sleep 2
  done
  sleep 5
  stop
  grep SMOKE "$log" || true
  if ! grep -q "SMOKE PHASE $phase DONE" "$log"; then
    tail -100 "$log"
    exit 1
  fi
done
