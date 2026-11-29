#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null

observed_owner_mode(){ stat -c %u:%a -- "$1"; }
expected_owner_mode(){ printf '%s:600' "$(id -u)"; }

classify_launcher(){
  local path="$1" expected_path="$2" expected_size="$3" expected_hash="$4"
  [[ -f "$path" && ! -L "$path" ]] || { printf '%s\n' LAUNCHER_FAIL_TYPE; return 1; }
  [[ "$(realpath -e -- "$path")" == "$expected_path" ]] || { printf '%s\n' LAUNCHER_FAIL_PATH; return 1; }
  [[ "$(observed_owner_mode "$path")" == "$(expected_owner_mode)" ]] || { printf '%s\n' LAUNCHER_FAIL_OWNER_MODE; return 1; }
  [[ "$(stat -c %s -- "$path")" == "$expected_size" ]] || { printf '%s\n' LAUNCHER_FAIL_SIZE; return 1; }
  [[ "$(sha256sum -- "$path" | cut -d' ' -f1)" == "$expected_hash" ]] || { printf '%s\n' LAUNCHER_FAIL_HASH; return 1; }
  [[ "$(LC_ALL=C tr -cd '\r' <"$path" | wc -c | tr -d '[:space:]')" == 0 ]] || { printf '%s\n' LAUNCHER_FAIL_CR; return 1; }
  /usr/bin/bash -n "$path" || { printf '%s\n' LAUNCHER_FAIL_SYNTAX; return 1; }
  printf '%s\n' LAUNCHER_PREFLIGHT_PASS
}

readonly LAUNCHER='/home/jvpanettiere/package8-v4-cloudshell-transfer-launcher.sh'
classify_launcher "$LAUNCHER" "$LAUNCHER" 2954 9eade87ad095e6bf6bf6371cdaa144b96bf36b3637f5625f6f6c0d8ee9365984
