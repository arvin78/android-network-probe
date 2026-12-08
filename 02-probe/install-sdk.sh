#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p out
report="out/sdk-install-receipt.txt"
if [[ "${1:-}" == "--append-receipt" ]]; then
  touch "$report"
else
  : > "$report"
fi
record() {
  printf '%s\n' "$@" >> "$report" || {
    printf 'SDK_LOG_CAPTURE_FAILED: receipt write failed\n%s\n' "$@" >&2
    return 1
  }
}
trap 'rc=$?; record "SDK_SCRIPT_EXIT=$rc" || { if (( rc == 0 )); then exit 1; fi; }' EXIT

# Drain the remaining input even if a log consumer fails, so a diagnostic failure
# cannot manufacture SIGPIPE on the SDK command or on the sanitizer.
drain_on_failure() {
  local rc=0
  "$@" || rc=$?
  if (( rc != 0 )); then cat >/dev/null || true; fi
  return "$rc"
}

# Snapshot PIPESTATUS immediately; even a successful last command does not prove capture worked.
run_logged() {
  local stage="$1" feeder_rc=0
  local -a p
  shift
  if [[ "$stage" == SDK_LICENSES ]]; then
    # The runner can inherit SIGPIPE ignored; GNU yes then exits 1 on normal EPIPE.
    # Reset it only for the feeder so normal downstream closure is unambiguous (141).
    env --default-signal=PIPE yes | "$@" 2>&1 | drain_on_failure bash host-network.sh --sanitize | drain_on_failure tail -n 160 >> "$report"
    p=("${PIPESTATUS[@]}")
    feeder_rc="${p[0]}"
    p=("${p[@]:1}")
  else
    "$@" 2>&1 | drain_on_failure bash host-network.sh --sanitize | drain_on_failure tail -n 160 >> "$report"
    p=("${PIPESTATUS[@]}")
  fi
  command_rc="${p[0]}"
  capture_rc=0
  if [[ "$stage" == SDK_LICENSES ]]; then
    record "SDK_LICENSES_YES_EXIT=$feeder_rc" || capture_rc=1
    # yes normally stops at SIGPIPE when sdkmanager closes its input.
    if (( feeder_rc != 0 && feeder_rc != 141 )); then
      record "SDK_DIAGNOSTIC_REASON=SDK_LICENSE_FEEDER_FAILED" || true
      capture_rc="$feeder_rc"
    fi
  fi
  record "${stage}_EXIT=$command_rc" "${stage}_SANITIZER_EXIT=${p[1]}" "${stage}_TAIL_EXIT=${p[2]}" || capture_rc=1
  if (( p[1] != 0 )); then capture_rc="${p[1]}"; elif (( p[2] != 0 )); then capture_rc="${p[2]}"; fi
  if (( capture_rc != 0 )); then
    record "SDK_DIAGNOSTIC_REASON=SDK_LOG_CAPTURE_FAILED" "SDK_LOG_CAPTURE_STAGE=$stage" || true
  fi
  if (( command_rc != 0 )); then return "$command_rc"; fi
  return "$capture_rc"
}

fail() {
  local reason="$1" rc="$2"
  record "SDK_FAILURE_REASON=$reason" "SDK_PRIMARY_EXIT=$rc" || true
  exit "$rc"
}

run_sdk_stage() {
  local stage="$1" failure_reason="$2" rc
  shift 2
  if run_logged "$stage" "$@"; then return 0; else rc=$?; fi
  if (( command_rc != 0 )); then fail "$failure_reason" "$command_rc"; fi
  fail SDK_LOG_CAPTURE_FAILED "$rc"
}

sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
: "${sdk:?Set ANDROID_HOME or ANDROID_SDK_ROOT to the Android SDK directory}"

sdkmanager_bin="$(command -v sdkmanager || true)"
if [[ -z "$sdkmanager_bin" ]]; then
  for candidate in "$sdk"/cmdline-tools/latest/bin/sdkmanager "$sdk"/cmdline-tools/*/bin/sdkmanager; do
    if [[ -x "$candidate" ]]; then
      sdkmanager_bin="$candidate"
      break
    fi
  done
fi
if [[ -z "$sdkmanager_bin" || ! -x "$sdkmanager_bin" ]]; then
  record SDKMANAGER_NOT_FOUND || true
  fail SDKMANAGER_NOT_FOUND 2
fi

run_sdk_stage SDK_LICENSES SDK_LICENSE_ACCEPTANCE_FAILED "$sdkmanager_bin" --sdk_root="$sdk" --licenses
run_sdk_stage SDK_INSTALL SDK_INSTALL_FAILED "$sdkmanager_bin" --sdk_root="$sdk" --install \
  "platform-tools" \
  "platforms;android-35" \
  "build-tools;35.0.0" \
  "emulator" \
  "system-images;android-33;default;x86_64"
run_sdk_stage SDK_LIST SDK_LIST_FAILED "$sdkmanager_bin" --sdk_root="$sdk" --list_installed

# Always check both trusted SDK binaries after version check, even if the launcher reports success.
version_capture_rc=0
if run_logged EMULATOR_VERSION "$sdk/emulator/emulator" -version; then :; else version_capture_rc="$capture_rc"; fi
version_rc="$command_rc"
missing=0
target_missing=0
ldd_failure_rc=0
diagnostic_capture_rc="$version_capture_rc"
# The installed launcher extends the loader search path before exec'ing QEMU.
# Recreate only those bundled paths for the direct QEMU dependency check; do not
# inherit unrelated runner library paths or modify the environment of later steps.
qemu_library_path=""
qemu_library_dirs=()
for dir in lib64/libstdc++ lib64/vulkan lib64/gles_swiftshader lib64 lib64/qt/lib; do
  if [[ -d "$sdk/emulator/$dir" ]]; then
    qemu_library_path+="${qemu_library_path:+:}$sdk/emulator/$dir"
    qemu_library_dirs+=("$dir")
  fi
done
not_found='^[[:space:]]*([[:alnum:].+_-]+)[[:space:]]+=>[[:space:]]+not[[:space:]]+found([[:space:]]|$)'
for role in LAUNCHER QEMU; do
  case "$role" in
    LAUNCHER) rel=emulator/emulator ;;
    QEMU) rel=emulator/qemu/linux-x86_64/qemu-system-x86_64 ;;
  esac
  target="$sdk/$rel"
  if [[ ! -f "$target" || ! -x "$target" ]]; then
    record "EMULATOR_LDD_TARGET_UNAVAILABLE=$rel" "EMULATOR_LDD_${role}_TARGET_EXIT=2" \
      "SDK_DIAGNOSTIC_REASON=SDK_EMULATOR_BINARY_MISSING_OR_NOT_EXECUTABLE" || diagnostic_capture_rc=1
    target_missing=1
    continue
  fi
  ldd_rc=0
  if [[ "$role" == QEMU ]]; then
    dirs="$(IFS=:; printf '%s' "${qemu_library_dirs[*]}")"
    record "EMULATOR_LDD_QEMU_BUNDLED_LIBRARY_DIRS=${dirs:-none}" || diagnostic_capture_rc=1
    ldd_output="$(LC_ALL=C LD_LIBRARY_PATH="$qemu_library_path" ldd "$target" 2>&1)" || ldd_rc=$?
  else
    ldd_output="$(LC_ALL=C ldd "$target" 2>&1)" || ldd_rc=$?
  fi
  record "EMULATOR_LDD_TARGET=$rel" "EMULATOR_LDD_EXIT=$ldd_rc" "EMULATOR_LDD_${role}_EXIT=$ldd_rc" || diagnostic_capture_rc=1
  if (( ldd_rc != 0 )); then
    record "SDK_DIAGNOSTIC_REASON=SDK_EMULATOR_LDD_FAILED" || diagnostic_capture_rc=1
    if (( ldd_failure_rc == 0 )); then ldd_failure_rc="$ldd_rc"; fi
  fi
  if run_logged "EMULATOR_LDD_${role}_LOG" printf '%s\n' "$ldd_output"; then :; else
    diagnostic_capture_rc=$?
    record "SDK_DIAGNOSTIC_REASON=SDK_LOG_CAPTURE_FAILED" "SDK_LDD_LOG_CAPTURE_TARGET=$rel" || true
  fi
  # Even if the sanitized output could not be saved, keep safe, validated library names and their target.
  unset seen
  declare -A seen=()
  while IFS= read -r line; do
    if [[ "$line" =~ $not_found ]]; then
      library="${BASH_REMATCH[1]}"
      if [[ ! "${seen[$library]+listed}" ]]; then
        seen["$library"]=1
        record "EMULATOR_LDD_MISSING=$library" "EMULATOR_LDD_MISSING_DETAIL=$rel|$library|ldd_exit=$ldd_rc" || diagnostic_capture_rc=1
      fi
      missing=1
    fi
  done <<< "$ldd_output"
done

if (( missing )); then record "SDK_DIAGNOSTIC_REASON=SDK_EMULATOR_SHARED_LIBRARIES_MISSING" || diagnostic_capture_rc=1; fi
if (( version_rc != 0 )); then
  record "SDK_DIAGNOSTIC_REASON=SDK_EMULATOR_VERSION_FAILED" || diagnostic_capture_rc=1
  if (( missing )); then fail SDK_EMULATOR_SHARED_LIBRARIES_MISSING "$version_rc"; fi
  if (( target_missing )); then fail SDK_EMULATOR_BINARY_MISSING_OR_NOT_EXECUTABLE "$version_rc"; fi
  fail SDK_EMULATOR_VERSION_FAILED "$version_rc"
fi
if (( diagnostic_capture_rc != 0 )); then fail SDK_LOG_CAPTURE_FAILED "$diagnostic_capture_rc"; fi
if (( target_missing )); then fail SDK_EMULATOR_BINARY_MISSING_OR_NOT_EXECUTABLE 2; fi
if (( missing )); then fail SDK_EMULATOR_SHARED_LIBRARIES_MISSING 1; fi
if (( ldd_failure_rc != 0 )); then fail SDK_EMULATOR_LDD_FAILED "$ldd_failure_rc"; fi
record "SDK_INSTALL_OK" || fail SDK_LOG_CAPTURE_FAILED 1
printf '%s\n' SDK_INSTALL_OK
