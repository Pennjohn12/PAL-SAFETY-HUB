#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null

readonly SOURCE='/home/jvpanettiere/pal-p8-staging-readonly-inventory-upload.sh'
readonly SOURCE_SIZE='38272'
readonly SOURCE_SHA='9cc5aeb9042166284f722032339d46014e66c9047ae618a680607f8e6ffe43e9'
readonly PARSER='/home/jvpanettiere/pal-p8-inventory-output-parser-upload.sh'
readonly PARSER_SHA='609e74dc5551d3777fd9c09a95c05f55c996b71600ca0f01baa88ed76e0321f0'
readonly EVIDENCE='/home/jvpanettiere/.pal-p8-inventory-evidence-f940ae9'
readonly LIMIT=65536
readonly PROC_ROOT='/proc'
out_pid=''; out_start=''; err_pid=''; err_start=''; child_pid=''; child_start=''; child_pgid=''; finalized=0; evidence_owned=0

emit() { printf '%s\n' "$1"; }
owned_file() { [[ -f "$1" && ! -L "$1" && "$(realpath -e -- "$1")" == "$1" && "$(stat -c %u:%a -- "$1")" == "$(id -u):600" ]]; }
valid_script() { owned_file "$1" && [[ "$(stat -c %s -- "$1")" == "$2" ]] && [[ "$(sha256sum -- "$1"|cut -d' ' -f1)" == "$3" ]] && [[ "$(LC_ALL=C tr -cd '\r' <"$1"|wc -c|tr -d '[:space:]')" == 0 ]] && /usr/bin/bash -n "$1"; }
valid_root() { [[ -d "$EVIDENCE" && ! -L "$EVIDENCE" && "$(realpath -e -- "$EVIDENCE")" == "$EVIDENCE" && "$(stat -c %u:%a -- "$EVIDENCE")" == "$(id -u):700" ]]; }
fixed_value() {
  case "$1:$2" in
    stage:PROVENANCE|stage:CAPTURE|stage:SOURCE|stage:VALIDATION|stage:COMPLETE|stage:TERMINATED|result:P8_INVENTORY_WRAPPER_PASS|result:P8_INVENTORY_WRAPPER_FAIL|cleanup:INVENTORY_EVIDENCE_CLEANUP_PASS|cleanup:INVENTORY_EVIDENCE_CLEANUP_FAIL) return 0 ;;
    *) return 1 ;;
  esac
}
write_record() {
  local name value tmp
  name="$1"
  value="$2"
  tmp="$EVIDENCE/.${name}.tmp"
  fixed_value "$name" "$value" || return 1
  [[ ! -e "$tmp" && ! -L "$tmp" ]] || return 1
  (set -o noclobber; printf '%s\n' "$value" >"$tmp") || return 1
  chmod 600 -- "$tmp" || return 1
  mv -f -- "$tmp" "$EVIDENCE/$name" || return 1
  owned_file "$EVIDENCE/$name"
}
parse_proc_stat() {
  local file="$1" line pid rest prefix
  local -a fields
  [[ -f "$file" && -r "$file" ]] || return 1
  IFS= read -r line <"$file" || return 1
  [[ ${#line} -le 8192 ]] || return 1
  pid=${line%% *}
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  rest=${line##*) }
  [[ "$rest" != "$line" ]] || return 1
  prefix=${line%"$rest"}
  [[ "$prefix" =~ ^${pid}\ \(.*\)\ $ ]] || return 1
  read -r -a fields <<<"$rest"
  (( ${#fields[@]} >= 20 )) || return 1
  [[ "${fields[0]}" =~ ^[A-Za-z]$ ]] || return 1
  for n in 1 2 3 19; do [[ "${fields[$n]}" =~ ^[0-9]+$ ]] || return 1; done
  [[ "${fields[19]}" =~ ^[1-9][0-9]*$ ]] || return 1
  printf '%s:%s:%s:%s:%s\n' "$pid" "${fields[1]}" "${fields[2]}" "${fields[3]}" "${fields[19]}"
}
proc_identity() { local parsed; parsed=$(parse_proc_stat "$PROC_ROOT/$1/stat") || return 1; printf '%s\n' "${parsed#*:}"; }
stop_one() {
  local pid="$1" start="$2" expected_ppid="$3" n identity
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 0
  kill -0 "$pid" 2>/dev/null || { wait "$pid" 2>/dev/null || true; return 0; }
  identity=$(proc_identity "$pid") || return 1
  [[ "$start" =~ ^[1-9][0-9]*$ && "$expected_ppid" =~ ^[1-9][0-9]*$ ]] || return 1
  [[ "$identity" =~ ^${expected_ppid}:[1-9][0-9]*:[1-9][0-9]*:${start}$ ]] || return 1
  kill -TERM "$pid" 2>/dev/null || return 1
  for n in $(seq 1 50); do
    kill -0 "$pid" 2>/dev/null || { wait "$pid" 2>/dev/null || true; return 0; }
    [[ "$(proc_identity "$pid")" == "$identity" ]] || return 1
    sleep .1
  done
  kill -KILL "$pid" 2>/dev/null || return 1
  for n in $(seq 1 20); do
    kill -0 "$pid" 2>/dev/null || { wait "$pid" 2>/dev/null || true; return 0; }
    [[ "$(proc_identity "$pid")" == "$identity" ]] || return 1
    sleep .1
  done
  return 1
}
group_count() { local stat parsed pid ppid pgrp session start count=0; for stat in "$PROC_ROOT"/[1-9]*/stat; do [[ -e "$stat" ]] || continue; parsed=$(parse_proc_stat "$stat") || return 2; IFS=: read -r pid ppid pgrp session start <<<"$parsed"; [[ "$pgrp" == "$1" ]] && count=$((count + 1)); done; printf '%s\n' "$count"; }
group_child() { local stat parsed pid ppid pgrp session start found=''; for stat in "$PROC_ROOT"/[1-9]*/stat; do [[ -e "$stat" ]] || continue; parsed=$(parse_proc_stat "$stat") || return 2; IFS=: read -r pid ppid pgrp session start <<<"$parsed"; if [[ "$ppid" == "$1" && "$pgrp" == "$pid" && "$session" == "$pid" ]]; then [[ -z "$found" ]] || return 2; found="$pid"; fi; done; [[ -n "$found" ]] || return 1; printf '%s\n' "$found"; }
stop_group() {
  local pid="$1" start="$2" pgid="$3" n identity count
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 0
  [[ "$pgid" =~ ^[1-9][0-9]*$ ]] || return 1
  kill -0 "$pid" 2>/dev/null || { [[ "$(group_count "$pgid")" == 0 ]] || return 1; wait "$pid" 2>/dev/null || true; return 0; }
  identity=$(proc_identity "$pid") || return 1
  [[ "$identity" =~ ^$$:[1-9][0-9]*:[1-9][0-9]*:${start}$ ]] || return 1
  [[ "$(group_count "$pgid")" != 0 ]] || { wait "$pid" 2>/dev/null || true; return 0; }
  kill -TERM -- "-$pgid" 2>/dev/null || return 1
  for n in $(seq 1 50); do count=$(group_count "$pgid") || return 1; [[ "$count" == 0 ]] && { wait "$pid" 2>/dev/null || true; return 0; }; sleep .1; done
  kill -KILL -- "-$pgid" 2>/dev/null || return 1
  for n in $(seq 1 20); do count=$(group_count "$pgid") || return 1; [[ "$count" == 0 ]] && { wait "$pid" 2>/dev/null || true; return 0; }; sleep .1; done
  return 1
}
stop_helpers() { local failed=0; stop_group "$child_pid" "$child_start" "$child_pgid" || failed=1; stop_one "$out_pid" "$out_start" "$$" || failed=1; stop_one "$err_pid" "$err_start" "$$" || failed=1; child_pid=''; child_start=''; child_pgid=''; out_pid=''; out_start=''; err_pid=''; err_start=''; return "$failed"; }
finalize() {
  local cleanup=INVENTORY_EVIDENCE_CLEANUP_PASS
  (( evidence_owned == 1 )) || return
  (( finalized == 0 )) || return
  finalized=1
  stop_helpers || cleanup=INVENTORY_EVIDENCE_CLEANUP_FAIL
  for pipe in stdout.pipe stderr.pipe; do
    if [[ -p "$EVIDENCE/$pipe" && ! -L "$EVIDENCE/$pipe" ]]; then rm -- "$EVIDENCE/$pipe" || cleanup=INVENTORY_EVIDENCE_CLEANUP_FAIL
    elif [[ -e "$EVIDENCE/$pipe" || -L "$EVIDENCE/$pipe" ]]; then cleanup=INVENTORY_EVIDENCE_CLEANUP_FAIL
    fi
  done
  [[ -f "$EVIDENCE/result" ]] || write_record result P8_INVENTORY_WRAPPER_FAIL || true
  [[ -f "$EVIDENCE/stage" ]] || write_record stage TERMINATED || true
  write_record cleanup "$cleanup" || true
  [[ "$cleanup" == INVENTORY_EVIDENCE_CLEANUP_PASS ]] || write_record result P8_INVENTORY_WRAPPER_FAIL || true
}
trap finalize EXIT
trap '(( evidence_owned == 1 )) && write_record stage TERMINATED || true; exit 129' HUP
trap '(( evidence_owned == 1 )) && write_record stage TERMINATED || true; exit 130' INT
trap '(( evidence_owned == 1 )) && write_record stage TERMINATED || true; exit 143' TERM
fail() { write_record result P8_INVENTORY_WRAPPER_FAIL || true; emit P8_INVENTORY_WRAPPER_FAIL; exit 1; }

valid_script "$SOURCE" "$SOURCE_SIZE" "$SOURCE_SHA" || { emit P8_INVENTORY_WRAPPER_FAIL; exit 1; }
parser_size=$(stat -c %s -- "$PARSER" 2>/dev/null) || { emit P8_INVENTORY_WRAPPER_FAIL; exit 1; }
valid_script "$PARSER" "$parser_size" "$PARSER_SHA" || { emit P8_INVENTORY_WRAPPER_FAIL; exit 1; }
[[ ! -e "$EVIDENCE" && ! -L "$EVIDENCE" ]] || { emit P8_INVENTORY_WRAPPER_FAIL; exit 1; }
mkdir -m 700 -- "$EVIDENCE" || { emit P8_INVENTORY_WRAPPER_FAIL; exit 1; }
valid_root || fail
evidence_owned=1
set -o noclobber
printf '%s\n' STARTED >"$EVIDENCE/STARTED" || fail
: >"$EVIDENCE/stdout"; : >"$EVIDENCE/stderr"
chmod 600 -- "$EVIDENCE/STARTED" "$EVIDENCE/stdout" "$EVIDENCE/stderr" || fail
write_record stage PROVENANCE || fail
/usr/bin/mkfifo -- "$EVIDENCE/stdout.pipe" "$EVIDENCE/stderr.pipe" || fail
chmod 600 -- "$EVIDENCE/stdout.pipe" "$EVIDENCE/stderr.pipe" || fail
write_record stage CAPTURE || fail
/usr/bin/head -c $((LIMIT + 1)) <"$EVIDENCE/stdout.pipe" >|"$EVIDENCE/stdout" & out_pid=$!; out_start=$(proc_identity "$out_pid") || fail; out_start=${out_start##*:}
/usr/bin/head -c $((LIMIT + 1)) <"$EVIDENCE/stderr.pipe" >|"$EVIDENCE/stderr" & err_pid=$!; err_start=$(proc_identity "$err_pid") || fail; err_start=${err_start##*:}
write_record stage SOURCE || fail
child=0
/usr/bin/setsid --fork --wait /usr/bin/timeout --signal=TERM --kill-after=10s 300s /usr/bin/env -u BASH_ENV -u ENV PAL_P8_INVENTORY_MODE=inventory /usr/bin/bash "$SOURCE" >|"$EVIDENCE/stdout.pipe" 2>|"$EVIDENCE/stderr.pipe" & child_pid=$!; child_start=$(proc_identity "$child_pid") || fail; child_start=${child_start##*:}
for n in $(seq 1 50); do child_pgid=$(group_child "$child_pid" 2>/dev/null) && break; sleep .02; done
[[ "$child_pgid" =~ ^[1-9][0-9]*$ ]] || fail
wait "$child_pid" || child=$?
child_pid=''; child_start=''; child_pgid=''
capture=0; wait "$out_pid" || capture=1; wait "$err_pid" || capture=1; out_pid=''; err_pid=''
rm -- "$EVIDENCE/stdout.pipe" "$EVIDENCE/stderr.pipe" || fail
write_record stage VALIDATION || fail
result=P8_INVENTORY_WRAPPER_FAIL
if [[ $child -eq 0 && $capture -eq 0 && ! -s "$EVIDENCE/stderr" && "$(stat -c %s -- "$EVIDENCE/stdout")" -le $LIMIT ]] && [[ "$(/usr/bin/bash "$PARSER" "$EVIDENCE/stdout")" == P8_INVENTORY_PARSE_PASS ]]; then result=P8_INVENTORY_WRAPPER_PASS; fi
for f in stdout stderr; do if [[ "$(stat -c %s -- "$EVIDENCE/$f")" -gt $LIMIT ]]; then /usr/bin/truncate -s $LIMIT -- "$EVIDENCE/$f" || fail; result=P8_INVENTORY_WRAPPER_FAIL; fi; done
write_record result "$result" || fail
write_record stage COMPLETE || fail
finalize
result=$(<"$EVIDENCE/result")
emit "$result"
[[ "$result" == P8_INVENTORY_WRAPPER_PASS ]]
