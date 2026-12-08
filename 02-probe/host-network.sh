#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
sanitize() {
  sed -E  -e 's#([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@[:space:]]+@#\1[redacted]@#g'  -e 's#(https?://[^?[:space:]]+)\?[^[:space:]]+#\1?[redacted]#g'  -e 's#((authorization|proxy-authorization|cookie|set-cookie)[[:space:]]*[:=]).*#\1 [redacted]#Ig'  -e 's#((access_token|token|key|password|signature)[[:space:]]*[:=][[:space:]]*)[^[:space:]&,;]+#\1[redacted]#Ig'  -e 's#(github_pat_|gh[pousr]_)[a-zA-Z0-9_]+#[redacted]#g'
}
if [[ "${1:-}" == "--sanitize" ]]; then
  sanitize
  exit
fi
mkdir -p out
report="out/host-network.txt"
: > "$report"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

probe() {
  local name="$1" url="$2" expected="$3"
  local metrics rc status error_class
  set +e
  metrics="$(curl --disable --noproxy '*' --silent --show-error \
    --connect-timeout 8 --max-time 15 \
    --output /dev/null \
    --write-out 'http=%{http_code}|ip=%{remote_ip}|tls_verify=%{ssl_verify_result}|dns_s=%{time_namelookup}|tcp_s=%{time_connect}|tls_s=%{time_appconnect}|total_s=%{time_total}' \
    "$url" 2>"$tmp/$name.stderr")"
  rc=$?
  set -e

  case "$rc" in
    0) error_class="NONE" ;;
    6) error_class="DNS_ERROR" ;;
    7) error_class="CONNECT_ERROR" ;;
    28) error_class="TIMEOUT" ;;
    35|51|58|60|77) error_class="TLS_ERROR" ;;
    *) error_class="CURL_ERROR" ;;
  esac

  status="FAIL"
  if [[ "$rc" -eq 0 && "$metrics" == "http=${expected}|"* && "$metrics" == *"|tls_verify=0|"* ]]; then
    status="PASS"
  fi
  printf '%s expected_http=%s curl_rc=%s curl_error=%s status=%s %s\n' \
    "$name" "$expected" "$rc" "$error_class" "$status" "${metrics:-NO_METRICS}" | tee -a "$report"
  if [[ -s "$tmp/$name.stderr" ]]; then
    printf '%s\n' "${name}_STDERR_BEGIN" >> "$report"
    sanitize < "$tmp/$name.stderr" | tail -n 40 >> "$report"
    printf '%s\n' "${name}_STDERR_END" >> "$report"
  fi
}

probe "google_generate_204" "https://www.google.com/generate_204" "204"
probe "example_com" "https://example.com/" "200"

if grep -q 'status=FAIL' "$report"; then
  echo "HOST_DIRECT_GATE=FAIL" | tee -a "$report"
else
  echo "HOST_DIRECT_GATE=PASS" | tee -a "$report"
fi

echo "HOST_PROBE_SCRIPT_EXIT=0" >> "$report"

# This is diagnostic only. Android's own probe is the acceptance gate.
exit 0
