#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

adb_bin="${ADB:-adb}"
timeout_bin="${TIMEOUT_BIN:-timeout}"
result_file="out/probe-result.txt"
summary_file="out/probe-summary.json"
mkdir -p out
rm -f "$result_file" "$summary_file"
fail_precheck() {
  printf 'PROBE_PRECHECK=%s\n' "$1" | tee -a "$result_file"
  python3 verify_result.py "$result_file" "$summary_file" || true
  exit "$2"
}

devices_output="$("$timeout_bin" 10 "$adb_bin" devices 2>>"$result_file")" ||
  fail_precheck ADB_LIST_FAILED 2
mapfile -t serials < <(
  printf '%s\n' "$devices_output" |
    awk 'NR > 1 && $2 == "device" { print $1 }'
)

if [[ "${#serials[@]}" -ne 1 ]]; then
  fail_precheck "ADB_DEVICE_COUNT_${#serials[@]}" 2
fi

serial="${serials[0]}"
if [[ "$serial" != emulator-* ]]; then
  fail_precheck NON_EMULATOR_DEVICE 2
fi

boot="$("$timeout_bin" 8 "$adb_bin" -s "$serial" shell getprop sys.boot_completed 2>>"$result_file" | tr -d '\r')" || fail_precheck ADB_BOOT_PROPERTY_FAILED 2
if [[ "$boot" != "1" ]]; then
  fail_precheck BOOT_NOT_READY 2
fi

api="$("$timeout_bin" 8 "$adb_bin" -s "$serial" shell getprop ro.build.version.sdk 2>>"$result_file" | tr -d '\r')" || fail_precheck ADB_API_PROPERTY_FAILED 2
if [[ "$api" != "33" ]]; then
  fail_precheck WRONG_ANDROID_API 2
fi

abi="$("$timeout_bin" 8 "$adb_bin" -s "$serial" shell getprop ro.product.cpu.abi 2>>"$result_file" | tr -d '\r')" || fail_precheck ADB_ABI_PROPERTY_FAILED 2
if [[ "$abi" != "x86_64" ]]; then
  fail_precheck WRONG_ANDROID_ABI 2
fi

# This package contains no user data. Remove only the disposable probe so a
# newly generated signing key cannot collide with an earlier probe build.
"$timeout_bin" 15 "$adb_bin" -s "$serial" uninstall probe.net >/dev/null 2>&1 || true
"$timeout_bin" 35 "$adb_bin" -s "$serial" install -r -t out/probe-debug.apk >>"$result_file" 2>&1 || {
  fail_precheck INSTALL_FAILED 3
}

set +e
"$timeout_bin" 75 "$adb_bin" -s "$serial" shell am instrument -w -r probe.net/.NetworkProbe \
  2>&1 | tr -d '\r' | tee -a "$result_file"
command_rc=${PIPESTATUS[0]}
set -e

if [[ "$command_rc" -ne 0 ]]; then
  printf 'INSTRUMENTATION_COMMAND_EXIT=%s\n' "$command_rc" >> "$result_file"
fi

set +e
python3 verify_result.py "$result_file" "$summary_file"
verify_rc=$?
set -e

if [[ "$command_rc" -ne 0 ]]; then
  exit 4
fi
exit "$verify_rc"
