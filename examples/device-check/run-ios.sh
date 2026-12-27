#!/usr/bin/env bash
set -euo pipefail
udid=$1
app=com.example.amplifydevicecheck
log=$(mktemp)

xcrun simctl spawn "$udid" log stream --level debug --style compact --predicate 'eventMessage CONTAINS "SMOKE"' > "$log" &
stream=$!
trap 'kill "$stream" 2> /dev/null || true' EXIT
sleep 5
xcrun simctl install "$udid" "$2"

for phase in 1 2; do
  xcrun simctl launch --terminate-running-process "$udid" "$app"
  for _ in $(seq 90); do
    if grep -qE "SMOKE (PHASE $phase DONE|FAIL)" "$log"; then break; fi
    sleep 2
  done
  cat "$log"
  if ! grep -q "SMOKE PHASE $phase DONE" "$log"; then
    xcrun simctl spawn "$udid" log show --last 5m --style compact --predicate 'process CONTAINS[c] "amplify"' | tail -200
    exit 1
  fi
done
