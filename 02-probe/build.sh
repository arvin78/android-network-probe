#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
: "${sdk:?Set ANDROID_HOME or ANDROID_SDK_ROOT}"
build_tools="$sdk/build-tools/35.0.0"
platform="$sdk/platforms/android-35/android.jar"

for tool in java javac keytool zip sha256sum; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "MISSING_TOOL=$tool" >&2
    exit 2
  }
done
javac_version="$(javac -version 2>&1 | awk '{print $2}')"
javac_major="${javac_version%%.*}"
[[ "$javac_major" =~ ^[0-9]+$ && "$javac_major" -ge 17 ]] || {
  echo "JDK_17_OR_NEWER_REQUIRED found=$javac_version" >&2
  exit 2
}
for tool in d8 aapt2 zipalign apksigner; do
  [[ -x "$build_tools/$tool" ]] || {
    echo "MISSING_ANDROID_BUILD_TOOL=$tool" >&2
    exit 2
  }
done
[[ -f "$platform" ]] || {
  echo "MISSING_ANDROID_PLATFORM=android-35" >&2
  exit 2
}

rm -f out/probe-debug.apk out/apk-sha256.txt out/probe-result.txt out/probe-summary.json
mkdir -p out
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/classes" "$tmp/dex"

{
  echo "BUILD_STARTED_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  java -version
  "$build_tools/aapt2" version
  "$build_tools/d8" --version
  "$build_tools/apksigner" version
} > out/build-receipt.txt 2>&1

javac --release 8 -Xlint:-options -cp "$platform" \
  -d "$tmp/classes" NetworkProbe.java >> out/build-receipt.txt 2>&1

mapfile -d '' -t class_files < <(find "$tmp/classes" -type f -name '*.class' -print0)
[[ "${#class_files[@]}" -gt 0 ]] || {
  echo "NO_COMPILED_CLASSES" >&2
  exit 3
}
"$build_tools/d8" --min-api 24 --lib "$platform" \
  --output "$tmp/dex" "${class_files[@]}" \
  >> out/build-receipt.txt 2>&1

"$build_tools/aapt2" link -I "$platform" \
  --manifest AndroidManifest.xml \
  --min-sdk-version 24 \
  --target-sdk-version 33 \
  --version-code 1 \
  --version-name 1.0 \
  -o "$tmp/base.apk" >> out/build-receipt.txt 2>&1

(cd "$tmp/dex" && zip -q "$tmp/base.apk" classes.dex)
"$build_tools/zipalign" -f -p 4 "$tmp/base.apk" "$tmp/aligned.apk" \
  >> out/build-receipt.txt 2>&1

keytool -genkeypair \
  -keystore "$tmp/disposable.jks" \
  -storepass android -keypass android \
  -alias probe \
  -dname 'CN=Disposable Independent Network Probe' \
  -keyalg RSA -keysize 2048 -validity 30 \
  >> out/build-receipt.txt 2>&1

"$build_tools/apksigner" sign \
  --ks "$tmp/disposable.jks" \
  --ks-pass pass:android \
  --out out/probe-debug.apk \
  "$tmp/aligned.apk" >> out/build-receipt.txt 2>&1

"$build_tools/zipalign" -c -v 4 out/probe-debug.apk >> out/build-receipt.txt 2>&1
"$build_tools/apksigner" verify --verbose --print-certs \
  out/probe-debug.apk >> out/build-receipt.txt 2>&1

sha256sum out/probe-debug.apk > out/apk-sha256.txt
echo "BUILD_OK" | tee -a out/build-receipt.txt
