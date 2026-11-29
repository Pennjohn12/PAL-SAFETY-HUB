#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null

readonly SOURCE='/home/jvpanettiere/pal-p8-processor-selftest-2e71a26-upload.sh'
readonly SOURCE_SIZE='38272'
readonly SOURCE_SHA='9cc5aeb9042166284f722032339d46014e66c9047ae618a680607f8e6ffe43e9'
readonly ATTEMPT='/tmp/pal-p8-processor-result-cb4f3b9'
readonly BASH_BIN='/usr/bin/bash'
readonly ENV_BIN='/usr/bin/env'
readonly TIMEOUT_BIN='/usr/bin/timeout'
readonly HEAD_BIN='/usr/bin/head'
readonly MKFIFO_BIN='/usr/bin/mkfifo'
readonly TRUNCATE_BIN='/usr/bin/truncate'
readonly OUTPUT_LIMIT_BYTES='65536'

stdout_capture_pid=''
stderr_capture_pid=''
stop_capture_helpers() {
  local pid
  for pid in "$stdout_capture_pid" "$stderr_capture_pid"; do
    if [[ "$pid" =~ ^[1-9][0-9]*$ ]] && kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
}
trap stop_capture_helpers EXIT
trap 'stop_capture_helpers; exit 129' HUP
trap 'stop_capture_helpers; exit 130' INT
trap 'stop_capture_helpers; exit 143' TERM

fixed_fail() { printf '%s\n' 'P8_PROCESSOR_WRAPPER_FAIL'; exit 1; }
owned_regular_600() {
  local path=$1
  [[ -f "$path" && ! -L "$path" ]] || return 1
  [[ "$(realpath -e -- "$path")" == "$path" ]] || return 1
  [[ "$(stat -c %u -- "$path")" == "$(id -u)" ]] || return 1
  [[ "$(stat -c %a -- "$path")" == 600 ]] || return 1
}
exact_line() {
  local path=$1 expected=$2 size=$3
  [[ "$(stat -c %s -- "$path")" == "$size" ]] || return 1
  cmp -s -- "$path" <(printf '%s\n' "$expected")
}
exact_entries() {
  local expected_count=$1 entry name
  shift
  local -a entries=( ) expected=( "$@" )
  shopt -s nullglob dotglob
  entries=( "$ATTEMPT"/* )
  shopt -u nullglob dotglob
  [[ ${#entries[@]} -eq $expected_count ]] || return 1
  for entry in "${entries[@]}"; do
    name=${entry##*/}
    [[ " ${expected[*]} " == *" $name "* ]] || return 1
  done
}
started_layout_valid() {
  attempt_valid || return 1
  exact_entries 3 STARTED stdout stderr || return 1
  owned_regular_600 "$ATTEMPT/STARTED" || return 1
  owned_regular_600 "$ATTEMPT/stdout" || return 1
  owned_regular_600 "$ATTEMPT/stderr" || return 1
  exact_line "$ATTEMPT/STARTED" STARTED 8 || return 1
}
completed_layout_valid() {
  local expected=$1
  started_layout_valid_without_inventory || return 1
  exact_entries 4 STARTED stdout stderr result || return 1
  owned_regular_600 "$ATTEMPT/result" || return 1
  exact_line "$ATTEMPT/result" "$expected" 26 || return 1
  [[ "$(stat -c %s -- "$ATTEMPT/stdout")" -le 65536 ]] || return 1
  [[ "$(stat -c %s -- "$ATTEMPT/stderr")" -le 65536 ]] || return 1
  if [[ "$expected" == P8_PROCESSOR_WRAPPER_PASS ]]; then
    exact_line "$ATTEMPT/stdout" P7_PROCESSOR_SELF_TEST_PASS 28 || return 1
    [[ ! -s "$ATTEMPT/stderr" ]] || return 1
  fi
}
started_layout_valid_without_inventory() {
  attempt_valid || return 1
  owned_regular_600 "$ATTEMPT/STARTED" || return 1
  owned_regular_600 "$ATTEMPT/stdout" || return 1
  owned_regular_600 "$ATTEMPT/stderr" || return 1
  exact_line "$ATTEMPT/STARTED" STARTED 8 || return 1
}
fifo_valid() {
  local path=$1
  [[ -p "$path" && ! -L "$path" ]] || return 1
  [[ "$(realpath -e -- "$path")" == "$path" ]] || return 1
  [[ "$(stat -c %u -- "$path")" == "$(id -u)" ]] || return 1
}
source_valid() {
  owned_regular_600 "$SOURCE" || return 1
  [[ "$(stat -c %s -- "$SOURCE")" == "$SOURCE_SIZE" ]] || return 1
  [[ "$(sha256sum -- "$SOURCE" | cut -d' ' -f1)" == "$SOURCE_SHA" ]] || return 1
  [[ "$(LC_ALL=C tr -cd '\r' <"$SOURCE" | wc -c | tr -d '[:space:]')" == 0 ]] || return 1
  "$BASH_BIN" -n "$SOURCE" >/dev/null 2>&1
}
attempt_valid() {
  [[ -d "$ATTEMPT" && ! -L "$ATTEMPT" ]] || return 1
  [[ "$(realpath -e -- "$ATTEMPT")" == "$ATTEMPT" ]] || return 1
  [[ "$(stat -c %u -- "$ATTEMPT")" == "$(id -u)" ]] || return 1
  [[ "$(stat -c %a -- "$ATTEMPT")" == 700 ]] || return 1
}

[[ -x "$BASH_BIN" && -x "$ENV_BIN" && -x "$TIMEOUT_BIN" && -x "$HEAD_BIN" &&
   -x "$MKFIFO_BIN" && -x "$TRUNCATE_BIN" ]] || fixed_fail
source_valid || fixed_fail
[[ ! -e "$ATTEMPT" && ! -L "$ATTEMPT" ]] || fixed_fail
mkdir -m 700 -- "$ATTEMPT" || fixed_fail
attempt_valid || fixed_fail

set -o noclobber
printf '%s\n' 'STARTED' >"$ATTEMPT/STARTED" || fixed_fail
: >"$ATTEMPT/stdout" || fixed_fail
: >"$ATTEMPT/stderr" || fixed_fail
chmod 600 -- "$ATTEMPT/STARTED" "$ATTEMPT/stdout" "$ATTEMPT/stderr" || fixed_fail
owned_regular_600 "$ATTEMPT/STARTED" || fixed_fail
owned_regular_600 "$ATTEMPT/stdout" || fixed_fail
owned_regular_600 "$ATTEMPT/stderr" || fixed_fail
started_layout_valid || fixed_fail

"$MKFIFO_BIN" -- "$ATTEMPT/stdout.pipe" "$ATTEMPT/stderr.pipe" || fixed_fail
chmod 600 -- "$ATTEMPT/stdout.pipe" "$ATTEMPT/stderr.pipe" || fixed_fail
fifo_valid "$ATTEMPT/stdout.pipe" || fixed_fail
fifo_valid "$ATTEMPT/stderr.pipe" || fixed_fail
"$HEAD_BIN" -c $((OUTPUT_LIMIT_BYTES + 1)) <"$ATTEMPT/stdout.pipe" >|"$ATTEMPT/stdout" 2>/dev/null &
stdout_capture_pid=$!
"$HEAD_BIN" -c $((OUTPUT_LIMIT_BYTES + 1)) <"$ATTEMPT/stderr.pipe" >|"$ATTEMPT/stderr" 2>/dev/null &
stderr_capture_pid=$!

child_status=0
"$TIMEOUT_BIN" --signal=TERM --kill-after=5s 30s \
  "$ENV_BIN" -u BASH_ENV -u ENV PAL_P8_INVENTORY_MODE=self-test-only \
  "$BASH_BIN" "$SOURCE" >|"$ATTEMPT/stdout.pipe" 2>|"$ATTEMPT/stderr.pipe" || child_status=$?
capture_status=0
wait "$stdout_capture_pid" || capture_status=1
wait "$stderr_capture_pid" || capture_status=1
stdout_capture_pid=''
stderr_capture_pid=''
fifo_valid "$ATTEMPT/stdout.pipe" || fixed_fail
fifo_valid "$ATTEMPT/stderr.pipe" || fixed_fail
rm -- "$ATTEMPT/stdout.pipe" "$ATTEMPT/stderr.pipe" || fixed_fail
[[ ! -e "$ATTEMPT/stdout.pipe" && ! -L "$ATTEMPT/stdout.pipe" &&
   ! -e "$ATTEMPT/stderr.pipe" && ! -L "$ATTEMPT/stderr.pipe" ]] || fixed_fail

result='P8_PROCESSOR_WRAPPER_FAIL'
if [[ $child_status -eq 0 && $capture_status -eq 0 ]] &&
   [[ ! -s "$ATTEMPT/stderr" ]] &&
   [[ "$(stat -c %s -- "$ATTEMPT/stdout")" == 28 ]] &&
   cmp -s -- "$ATTEMPT/stdout" <(printf '%s\n' 'P7_PROCESSOR_SELF_TEST_PASS'); then
  result='P8_PROCESSOR_WRAPPER_PASS'
fi
if [[ "$(stat -c %s -- "$ATTEMPT/stdout")" -gt "$OUTPUT_LIMIT_BYTES" ]]; then
  "$TRUNCATE_BIN" -s "$OUTPUT_LIMIT_BYTES" -- "$ATTEMPT/stdout" || fixed_fail
  result='P8_PROCESSOR_WRAPPER_FAIL'
fi
if [[ "$(stat -c %s -- "$ATTEMPT/stderr")" -gt "$OUTPUT_LIMIT_BYTES" ]]; then
  "$TRUNCATE_BIN" -s "$OUTPUT_LIMIT_BYTES" -- "$ATTEMPT/stderr" || fixed_fail
  result='P8_PROCESSOR_WRAPPER_FAIL'
fi

printf '%s\n' "$result" >"$ATTEMPT/.result.tmp" || fixed_fail
chmod 600 -- "$ATTEMPT/.result.tmp" || fixed_fail
owned_regular_600 "$ATTEMPT/.result.tmp" || fixed_fail
mv -n -- "$ATTEMPT/.result.tmp" "$ATTEMPT/result" || fixed_fail
[[ ! -e "$ATTEMPT/.result.tmp" && ! -L "$ATTEMPT/.result.tmp" ]] || fixed_fail
owned_regular_600 "$ATTEMPT/result" || fixed_fail
completed_layout_valid "$result" || fixed_fail
printf '%s\n' "$result"
[[ "$result" == P8_PROCESSOR_WRAPPER_PASS ]]
