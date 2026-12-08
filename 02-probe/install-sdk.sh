#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p out
report="out/sdk-install-receipt.txt"
: > "$report"
trap 'rc=$?; printf "SDK_SCRIPT_EXIT=%s\n" "$rc" >> "$report"' EXIT
run_logged() {
  local stage="$1" rc=0
  shift
  set +e
  "$@" 2>&1 | bash host-network.sh --sanitize | tail -n 160 >> "$report"
  rc=${PIPESTATUS[0]}
  set -e
  printf '%s_EXIT=%s\n' "$stage" "$rc" >> "$report"
  return "$rc"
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
  echo "SDKMANAGER_NOT_FOUND" | tee -a "$report" >&2
  exit 2
fi

mkdir -p "$(dirname "$0")/out"
set +e
yes | "$sdkmanager_bin" --sdk_root="$sdk" --licenses 2>&1 | bash host-network.sh --sanitize | tail -n 160 >> "$report"
license_rc=${PIPESTATUS[1]}
set -e
printf 'SDK_LICENSES_EXIT=%s\n' "$license_rc" >> "$report"
if [[ "$license_rc" -ne 0 ]]; then
  echo "SDK_LICENSE_ACCEPTANCE_FAILED" >&2
  exit "$license_rc"
fi

run_logged SDK_INSTALL "$sdkmanager_bin" --sdk_root="$sdk" --install \
  "platform-tools" \
  "platforms;android-35" \
  "build-tools;35.0.0" \
  "emulator" \
  "system-images;android-33;default;x86_64"

run_logged SDK_LIST "$sdkmanager_bin" --sdk_root="$sdk" --list_installed
run_logged EMULATOR_VERSION "$sdk/emulator/emulator" -version
echo "SDK_INSTALL_OK" | tee -a "$report"
