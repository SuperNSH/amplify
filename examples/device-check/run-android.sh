#!/usr/bin/env bash
set -euo pipefail
app=com.example.amplifydevicecheck
adb install -r "$1"/*.apk

for phase in 1 2; do
  adb logcat -c
  adb shell am force-stop "$app"
  adb shell monkey -p "$app" -c android.intent.category.LAUNCHER 1 > /dev/null
  for _ in $(seq 90); do
    log=$(adb logcat -d -s nsh:V)
    if grep -qE "SMOKE (PHASE $phase DONE|FAIL)" <<< "$log"; then break; fi
    sleep 2
  done
  grep SMOKE <<< "$log" || true
  if ! grep -q "SMOKE PHASE $phase DONE" <<< "$log"; then
    adb logcat -d | tail -200
    exit 1
  fi
done
