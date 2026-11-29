#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null

readonly SOURCE='/home/jvpanettiere/pal-p8-staging-readonly-inventory-v10.sh'
readonly SOURCE_SIZE='65526'
readonly SOURCE_SHA='c7ef787ea613f6f7a428ffa8c8cbca889d27dea43abe59677991a528bbcdd173'
readonly PARSER='/home/jvpanettiere/pal-p8-inventory-output-parser-v10.sh'
readonly PARSER_SHA='906045870942766ddd89c365c48aecea740279baab19f82e1893c9218fc50132'
readonly DIAGNOSTIC='/home/jvpanettiere/pal-p8-inventory-diagnostic-protocol-v10.sh'
readonly DIAGNOSTIC_V10_SHA='c44c5a7dd212357c8daa39e10dc9789444c19b74ae79098c51dcfcf4b9bd799e'
readonly EVIDENCE='/home/jvpanettiere/.pal-p8-inventory-evidence-v10-5521415'
readonly OUTPUT_LIMIT=65536
readonly DIAGNOSTIC_V10_LIMIT=8192
readonly PROC_ROOT='/proc'
out_pid=''; out_start=''; err_pid=''; err_start=''; diag_pid=''; diag_start=''; child_pid=''; child_start=''; child_pgid=''
evidence_owned=0; finalized=0

emit() { printf '%s\n' "$1"; }
owned_file() { [[ -f "$1" && ! -L "$1" && "$(realpath -e -- "$1")" == "$1" && "$(stat -c %u:%a -- "$1")" == "$(id -u):600" ]]; }
valid_script() { owned_file "$1" && [[ "$(stat -c %s -- "$1")" == "$2" ]] && [[ "$(sha256sum -- "$1"|cut -d' ' -f1)" == "$3" ]] && [[ "$(LC_ALL=C tr -cd '\r' <"$1"|wc -c|tr -d '[:space:]')" == 0 ]] && /usr/bin/bash -n "$1"; }
valid_root() { [[ -d "$EVIDENCE" && ! -L "$EVIDENCE" && "$(realpath -e -- "$EVIDENCE")" == "$EVIDENCE" && "$(stat -c %u:%a -- "$EVIDENCE")" == "$(id -u):700" ]]; }
fixed_value() { case "$1:$2" in stage:PROVENANCE|stage:CAPTURE|stage:SOURCE|stage:VALIDATION|stage:COMPLETE|stage:TERMINATED|result:P8_INVENTORY_V10_PASS|result:P8_INVENTORY_V10_FAIL|cleanup:INVENTORY_EVIDENCE_CLEANUP_PASS|cleanup:INVENTORY_EVIDENCE_CLEANUP_FAIL|diagnostic:DIAGNOSTIC_V10_COMPLETE_SUCCESS|diagnostic:DIAGNOSTIC_V10_COMPLETE_FAIL_STARTUP|diagnostic:DIAGNOSTIC_V10_COMPLETE_FAIL_P7_SELF_TEST|diagnostic:DIAGNOSTIC_V10_COMPLETE_FAIL_SESSION|diagnostic:DIAGNOSTIC_V10_COMPLETE_FAIL_PROPOSED_SA|diagnostic:DIAGNOSTIC_V10_COMPLETE_FAIL_INFRASTRUCTURE|diagnostic:DIAGNOSTIC_V10_COMPLETE_FAIL_P8_COUNTS|diagnostic:DIAGNOSTIC_V10_COMPLETE_FAIL_P7_BINDING|diagnostic:DIAGNOSTIC_V10_COMPLETE_FAIL_P6_SCANNER_REVISION|diagnostic:DIAGNOSTIC_V10_COMPLETE_FAIL_P6_SCANNER_TRAFFIC|diagnostic:DIAGNOSTIC_V10_COMPLETE_FAIL_P6_CVD_SCHEDULER_PROCESS|diagnostic:DIAGNOSTIC_V10_COMPLETE_FAIL_P6_CVD_SCHEDULER_DRIFT|diagnostic:DIAGNOSTIC_V10_COMPLETE_FAIL_P6_CVD_SCHEDULER|diagnostic:DIAGNOSTIC_V10_COMPLETE_FAIL_P6_EVENTARC_PROCESS|diagnostic:DIAGNOSTIC_V10_COMPLETE_FAIL_P6_EVENTARC_DRIFT|diagnostic:DIAGNOSTIC_V10_COMPLETE_FAIL_P6_EVENTARC|diagnostic:DIAGNOSTIC_V10_COMPLETE_FAIL_API_CHECKS|diagnostic:DIAGNOSTIC_V10_COMPLETE_FAIL_IAM_COUNTS|diagnostic:DIAGNOSTIC_V10_COMPLETE_FAIL_MANIFEST|diagnostic:DIAGNOSTIC_V10_COMPLETE_FAIL_FINAL_OUTPUT|diagnostic:DIAGNOSTIC_V10_CLEANUP_FAILED|diagnostic:DIAGNOSTIC_V10_INCOMPLETE|diagnostic:DIAGNOSTIC_V10_EMPTY|diagnostic:DIAGNOSTIC_V10_INVALID|diagnostic:DIAGNOSTIC_V10_CAPPED) return 0;; *) return 1;; esac; }
write_record() { local name="$1" value="$2" tmp="$EVIDENCE/.$1.tmp"; fixed_value "$name" "$value" || return 1; [[ ! -e "$tmp" && ! -L "$tmp" ]] || return 1; (set -o noclobber; printf '%s\n' "$value" >"$tmp") || return 1; chmod 600 -- "$tmp" || return 1; mv -f -- "$tmp" "$EVIDENCE/$name" || return 1; owned_file "$EVIDENCE/$name"; }
parse_proc_stat() { local file="$1" line pid rest prefix; local -a fields; [[ -f "$file" && -r "$file" ]] || return 1; IFS= read -r line <"$file" || return 1; [[ ${#line} -le 8192 ]] || return 1; pid=${line%% *}; [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1; rest=${line##*) }; [[ "$rest" != "$line" ]] || return 1; prefix=${line%"$rest"}; [[ "$prefix" =~ ^${pid}\ \(.*\)\ $ ]] || return 1; read -r -a fields <<<"$rest"; (( ${#fields[@]} >= 20 )) || return 1; for n in 1 2 3 19; do [[ "${fields[$n]}" =~ ^[0-9]+$ ]] || return 1; done; printf '%s:%s:%s:%s:%s\n' "$pid" "${fields[1]}" "${fields[2]}" "${fields[3]}" "${fields[19]}"; }
proc_identity() { local parsed; parsed=$(parse_proc_stat "$PROC_ROOT/$1/stat") || return 1; printf '%s\n' "${parsed#*:}"; }
group_count() { local stat parsed pid ppid pgrp session start count=0; for stat in "$PROC_ROOT"/[1-9]*/stat; do [[ -e "$stat" ]] || continue; parsed=$(parse_proc_stat "$stat") || return 2; IFS=: read -r pid ppid pgrp session start <<<"$parsed"; [[ "$pgrp" == "$1" ]] && count=$((count+1)); done; printf '%s\n' "$count"; }
group_child() { local stat parsed pid ppid pgrp session start found=''; for stat in "$PROC_ROOT"/[1-9]*/stat; do [[ -e "$stat" ]] || continue; parsed=$(parse_proc_stat "$stat") || return 2; IFS=: read -r pid ppid pgrp session start <<<"$parsed"; if [[ "$ppid" == "$1" && "$pgrp" == "$pid" && "$session" == "$pid" ]]; then [[ -z "$found" ]] || return 2; found="$pid"; fi; done; [[ -n "$found" ]] || return 1; printf '%s\n' "$found"; }
stop_one() { local pid="$1" start="$2" expected_ppid="$3" identity n; [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 0; kill -0 "$pid" 2>/dev/null || { wait "$pid" 2>/dev/null || true; return 0; }; identity=$(proc_identity "$pid") || return 1; [[ "$identity" =~ ^${expected_ppid}:[1-9][0-9]*:[1-9][0-9]*:${start}$ ]] || return 1; kill -TERM "$pid" 2>/dev/null || return 1; for n in $(seq 1 50); do kill -0 "$pid" 2>/dev/null || { wait "$pid" 2>/dev/null || true; return 0; }; [[ "$(proc_identity "$pid")" == "$identity" ]] || return 1; sleep .1; done; kill -KILL "$pid" 2>/dev/null || return 1; for n in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || { wait "$pid" 2>/dev/null || true; return 0; }; [[ "$(proc_identity "$pid")" == "$identity" ]] || return 1; sleep .1; done; return 1; }
stop_group() { local pid="$1" start="$2" pgid="$3" identity count n; [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 0; kill -0 "$pid" 2>/dev/null || { [[ "$(group_count "$pgid")" == 0 ]] || return 1; wait "$pid" 2>/dev/null || true; return 0; }; identity=$(proc_identity "$pid") || return 1; [[ "$identity" =~ ^$$:[1-9][0-9]*:[1-9][0-9]*:${start}$ ]] || return 1; kill -TERM -- "-$pgid" 2>/dev/null || return 1; for n in $(seq 1 50); do count=$(group_count "$pgid") || return 1; [[ "$count" == 0 ]] && { wait "$pid" 2>/dev/null || true; return 0; }; sleep .1; done; kill -KILL -- "-$pgid" 2>/dev/null || return 1; for n in $(seq 1 20); do count=$(group_count "$pgid") || return 1; [[ "$count" == 0 ]] && { wait "$pid" 2>/dev/null || true; return 0; }; sleep .1; done; return 1; }
stop_helpers() { local failed=0; stop_group "$child_pid" "$child_start" "$child_pgid" || failed=1; stop_one "$out_pid" "$out_start" "$$" || failed=1; stop_one "$err_pid" "$err_start" "$$" || failed=1; stop_one "$diag_pid" "$diag_start" "$$" || failed=1; child_pid=''; out_pid=''; err_pid=''; diag_pid=''; return "$failed"; }
finalize() { local cleanup=INVENTORY_EVIDENCE_CLEANUP_PASS pipe; (( evidence_owned == 1 && finalized == 0 )) || return 0; finalized=1; stop_helpers || cleanup=INVENTORY_EVIDENCE_CLEANUP_FAIL; for pipe in stdout.pipe stderr.pipe diagnostic.pipe; do if [[ -p "$EVIDENCE/$pipe" && ! -L "$EVIDENCE/$pipe" ]]; then rm -- "$EVIDENCE/$pipe" || cleanup=INVENTORY_EVIDENCE_CLEANUP_FAIL; elif [[ -e "$EVIDENCE/$pipe" || -L "$EVIDENCE/$pipe" ]]; then cleanup=INVENTORY_EVIDENCE_CLEANUP_FAIL; fi; done; [[ -f "$EVIDENCE/result" ]] || write_record result P8_INVENTORY_V10_FAIL || true; [[ -f "$EVIDENCE/stage" ]] || write_record stage TERMINATED || true; write_record cleanup "$cleanup" || true; [[ "$cleanup" == INVENTORY_EVIDENCE_CLEANUP_PASS ]] || write_record result P8_INVENTORY_V10_FAIL || true; }
trap finalize EXIT
trap '(( evidence_owned == 1 )) && write_record stage TERMINATED || true; exit 129' HUP
trap '(( evidence_owned == 1 )) && write_record stage TERMINATED || true; exit 130' INT
trap '(( evidence_owned == 1 )) && write_record stage TERMINATED || true; exit 143' TERM
fail() { write_record result P8_INVENTORY_V10_FAIL || true; emit P8_INVENTORY_V10_FAIL; exit 1; }

valid_script "$SOURCE" "$SOURCE_SIZE" "$SOURCE_SHA" || { emit P8_INVENTORY_V10_FAIL; exit 1; }
parser_size=$(stat -c %s -- "$PARSER") || { emit P8_INVENTORY_V10_FAIL; exit 1; }
valid_script "$PARSER" "$parser_size" "$PARSER_SHA" || { emit P8_INVENTORY_V10_FAIL; exit 1; }
diagnostic_size=$(stat -c %s -- "$DIAGNOSTIC") || { emit P8_INVENTORY_V10_FAIL; exit 1; }
valid_script "$DIAGNOSTIC" "$diagnostic_size" "$DIAGNOSTIC_V10_SHA" || { emit P8_INVENTORY_V10_FAIL; exit 1; }
[[ ! -e "$EVIDENCE" && ! -L "$EVIDENCE" ]] || { emit P8_INVENTORY_V10_FAIL; exit 1; }
mkdir -m 700 -- "$EVIDENCE" || { emit P8_INVENTORY_V10_FAIL; exit 1; }; valid_root || fail; evidence_owned=1
set -o noclobber; printf '%s\n' STARTED >"$EVIDENCE/STARTED" || fail; : >"$EVIDENCE/stdout"; : >"$EVIDENCE/stderr"; : >"$EVIDENCE/diagnostic.raw"; chmod 600 -- "$EVIDENCE/STARTED" "$EVIDENCE/stdout" "$EVIDENCE/stderr" "$EVIDENCE/diagnostic.raw" || fail
write_record stage PROVENANCE || fail
/usr/bin/mkfifo -- "$EVIDENCE/stdout.pipe" "$EVIDENCE/stderr.pipe" "$EVIDENCE/diagnostic.pipe" || fail; chmod 600 -- "$EVIDENCE/"*.pipe || fail
write_record stage CAPTURE || fail
/usr/bin/head -c $((OUTPUT_LIMIT+1)) <"$EVIDENCE/stdout.pipe" >|"$EVIDENCE/stdout" & out_pid=$!; out_start=$(proc_identity "$out_pid") || fail; out_start=${out_start##*:}
/usr/bin/head -c $((OUTPUT_LIMIT+1)) <"$EVIDENCE/stderr.pipe" >|"$EVIDENCE/stderr" & err_pid=$!; err_start=$(proc_identity "$err_pid") || fail; err_start=${err_start##*:}
/usr/bin/head -c $((DIAGNOSTIC_V10_LIMIT+1)) <"$EVIDENCE/diagnostic.pipe" >|"$EVIDENCE/diagnostic.raw" & diag_pid=$!; diag_start=$(proc_identity "$diag_pid") || fail; diag_start=${diag_start##*:}
write_record stage SOURCE || fail
child=0
/usr/bin/setsid --fork --wait /usr/bin/timeout --signal=TERM --kill-after=10s 300s /usr/bin/env -u BASH_ENV -u ENV PAL_P8_INVENTORY_MODE=inventory PAL_P8_DIAGNOSTIC_MODE=fixed-fd3-v10 /usr/bin/bash -c 'exec 3>"$1"; exec /usr/bin/bash "$2"' p8 "$EVIDENCE/diagnostic.pipe" "$SOURCE" >|"$EVIDENCE/stdout.pipe" 2>|"$EVIDENCE/stderr.pipe" & child_pid=$!; child_start=$(proc_identity "$child_pid") || fail; child_start=${child_start##*:}
for n in $(seq 1 50); do child_pgid=$(group_child "$child_pid" 2>/dev/null) && break; sleep .02; done; [[ "$child_pgid" =~ ^[1-9][0-9]*$ ]] || fail
wait "$child_pid" || child=$?; child_pid=''; child_start=''; child_pgid=''
capture=0; wait "$out_pid" || capture=1; wait "$err_pid" || capture=1; wait "$diag_pid" || capture=1; out_pid=''; err_pid=''; diag_pid=''
rm -- "$EVIDENCE/stdout.pipe" "$EVIDENCE/stderr.pipe" "$EVIDENCE/diagnostic.pipe" || fail
write_record stage VALIDATION || fail
diagnostic=$(/usr/bin/bash "$DIAGNOSTIC" "$EVIDENCE/diagnostic.raw") || fail; write_record diagnostic "$diagnostic" || fail
result=P8_INVENTORY_V10_FAIL
if [[ $child -eq 0 && $capture -eq 0 && ! -s "$EVIDENCE/stderr" && "$(stat -c %s -- "$EVIDENCE/stdout")" -le $OUTPUT_LIMIT && "$(stat -c %s -- "$EVIDENCE/diagnostic.raw")" -lt $DIAGNOSTIC_V10_LIMIT && "$diagnostic" == DIAGNOSTIC_V10_COMPLETE_SUCCESS ]] && [[ "$(/usr/bin/bash "$PARSER" "$EVIDENCE/stdout")" == P8_INVENTORY_PARSE_PASS ]]; then result=P8_INVENTORY_V10_PASS; fi
for pair in stdout:$OUTPUT_LIMIT stderr:$OUTPUT_LIMIT diagnostic.raw:$DIAGNOSTIC_V10_LIMIT; do file=${pair%%:*}; limit=${pair##*:}; if [[ "$(stat -c %s -- "$EVIDENCE/$file")" -gt $limit ]]; then /usr/bin/truncate -s "$limit" -- "$EVIDENCE/$file" || fail; result=P8_INVENTORY_V10_FAIL; fi; done
write_record result "$result" || fail; write_record stage COMPLETE || fail; finalize; result=$(<"$EVIDENCE/result"); emit "$result"; [[ "$result" == P8_INVENTORY_V10_PASS ]]
