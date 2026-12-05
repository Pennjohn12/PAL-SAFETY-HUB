#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null

readonly ATTEMPT='/tmp/pal-p8-processor-result-cb4f3b9'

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
layout_valid() {
  local entry name
  local -a entries=( ) expected=( STARTED stdout stderr result )
  shopt -s nullglob dotglob
  entries=( "$ATTEMPT"/* )
  shopt -u nullglob dotglob
  [[ ${#entries[@]} -eq 4 ]] || return 1
  for entry in "${entries[@]}"; do
    name=${entry##*/}
    [[ " ${expected[*]} " == *" $name "* ]] || return 1
  done
  owned_regular_600 "$ATTEMPT/STARTED" || return 1
  owned_regular_600 "$ATTEMPT/stdout" || return 1
  owned_regular_600 "$ATTEMPT/stderr" || return 1
  owned_regular_600 "$ATTEMPT/result" || return 1
  exact_line "$ATTEMPT/STARTED" STARTED 8 || return 1
  [[ "$(stat -c %s -- "$ATTEMPT/stdout")" -le 65536 ]] || return 1
  [[ "$(stat -c %s -- "$ATTEMPT/stderr")" -le 65536 ]] || return 1
}

if [[ ! -e "$ATTEMPT" && ! -L "$ATTEMPT" ]]; then
  printf '%s\n' 'NOT_STARTED'
  exit 0
fi
if [[ ! -d "$ATTEMPT" || -L "$ATTEMPT" ]] ||
   [[ "$(realpath -e -- "$ATTEMPT")" != "$ATTEMPT" ]] ||
   [[ "$(stat -c %u -- "$ATTEMPT")" != "$(id -u)" ]] ||
   [[ "$(stat -c %a -- "$ATTEMPT")" != 700 ]]; then
  printf '%s\n' 'INCOMPLETE'
  exit 1
fi
if ! layout_valid; then
  printf '%s\n' 'INCOMPLETE'
  exit 1
fi
if exact_line "$ATTEMPT/result" P8_PROCESSOR_WRAPPER_PASS 26 &&
   exact_line "$ATTEMPT/stdout" P7_PROCESSOR_SELF_TEST_PASS 28 &&
   [[ ! -s "$ATTEMPT/stderr" ]]; then
  printf '%s\n' 'PASS'
elif exact_line "$ATTEMPT/result" P8_PROCESSOR_WRAPPER_FAIL 26; then
  printf '%s\n' 'FAIL'
else
  printf '%s\n' 'INCOMPLETE'
  exit 1
fi
