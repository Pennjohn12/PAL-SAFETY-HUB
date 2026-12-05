#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null

readonly SOURCE='/home/jvpanettiere/pal-p8-staging-readonly-inventory-upload.sh'
readonly SOURCE_SIZE='38272'
readonly SOURCE_SHA='9cc5aeb9042166284f722032339d46014e66c9047ae618a680607f8e6ffe43e9'
readonly PARSER='/home/jvpanettiere/pal-p8-inventory-output-parser-upload.sh'
readonly PARSER_SHA='609e74dc5551d3777fd9c09a95c05f55c996b71600ca0f01baa88ed76e0321f0'
readonly ATTEMPT='/tmp/pal-p8-inventory-result-1f549e7'
readonly LIMIT=65536
out_pid=''; err_pid=''
stop_helpers() { for pid in "$out_pid" "$err_pid"; do [[ "$pid" =~ ^[1-9][0-9]*$ ]] && kill -0 "$pid" 2>/dev/null && kill -TERM "$pid" 2>/dev/null || true; [[ "$pid" =~ ^[1-9][0-9]*$ ]] && wait "$pid" 2>/dev/null || true; done; }
trap stop_helpers EXIT
trap 'stop_helpers; exit 129' HUP
trap 'stop_helpers; exit 130' INT
trap 'stop_helpers; exit 143' TERM
fail() { printf '%s\n' P8_INVENTORY_WRAPPER_FAIL; exit 1; }
owned_file() { [[ -f "$1" && ! -L "$1" && "$(realpath -e -- "$1")" == "$1" && "$(stat -c %u -- "$1")" == "$(id -u)" && "$(stat -c %a -- "$1")" == 600 ]]; }
valid_script() { owned_file "$1" && [[ "$(stat -c %s -- "$1")" == "$2" ]] && [[ "$(sha256sum -- "$1"|cut -d' ' -f1)" == "$3" ]] && [[ "$(LC_ALL=C tr -cd '\r' <"$1"|wc -c|tr -d '[:space:]')" == 0 ]] && /usr/bin/bash -n "$1"; }
valid_attempt() { [[ -d "$ATTEMPT" && ! -L "$ATTEMPT" && "$(realpath -e -- "$ATTEMPT")" == "$ATTEMPT" && "$(stat -c %u -- "$ATTEMPT")" == "$(id -u)" && "$(stat -c %a -- "$ATTEMPT")" == 700 ]]; }
valid_script "$SOURCE" "$SOURCE_SIZE" "$SOURCE_SHA" || fail
parser_size=$(stat -c %s -- "$PARSER" 2>/dev/null) || fail
valid_script "$PARSER" "$parser_size" "$PARSER_SHA" || fail
[[ ! -e "$ATTEMPT" && ! -L "$ATTEMPT" ]] || fail
mkdir -m 700 -- "$ATTEMPT" || fail
valid_attempt || fail
set -o noclobber
printf '%s\n' STARTED >"$ATTEMPT/STARTED" || fail
: >"$ATTEMPT/stdout"; : >"$ATTEMPT/stderr"
chmod 600 -- "$ATTEMPT/STARTED" "$ATTEMPT/stdout" "$ATTEMPT/stderr" || fail
/usr/bin/mkfifo -- "$ATTEMPT/stdout.pipe" "$ATTEMPT/stderr.pipe" || fail
chmod 600 -- "$ATTEMPT/stdout.pipe" "$ATTEMPT/stderr.pipe" || fail
/usr/bin/head -c $((LIMIT + 1)) <"$ATTEMPT/stdout.pipe" >|"$ATTEMPT/stdout" & out_pid=$!
/usr/bin/head -c $((LIMIT + 1)) <"$ATTEMPT/stderr.pipe" >|"$ATTEMPT/stderr" & err_pid=$!
child=0
/usr/bin/timeout --signal=TERM --kill-after=10s 300s /usr/bin/env -u BASH_ENV -u ENV PAL_P8_INVENTORY_MODE=inventory /usr/bin/bash "$SOURCE" >|"$ATTEMPT/stdout.pipe" 2>|"$ATTEMPT/stderr.pipe" || child=$?
capture=0; wait "$out_pid" || capture=1; wait "$err_pid" || capture=1; out_pid=''; err_pid=''
rm -- "$ATTEMPT/stdout.pipe" "$ATTEMPT/stderr.pipe" || fail
result=P8_INVENTORY_WRAPPER_FAIL
if [[ $child -eq 0 && $capture -eq 0 && ! -s "$ATTEMPT/stderr" && "$(stat -c %s -- "$ATTEMPT/stdout")" -le $LIMIT ]] && [[ "$(/usr/bin/bash "$PARSER" "$ATTEMPT/stdout")" == P8_INVENTORY_PARSE_PASS ]]; then result=P8_INVENTORY_WRAPPER_PASS; fi
for f in stdout stderr; do if [[ "$(stat -c %s -- "$ATTEMPT/$f")" -gt $LIMIT ]]; then /usr/bin/truncate -s $LIMIT -- "$ATTEMPT/$f" || fail; result=P8_INVENTORY_WRAPPER_FAIL; fi; done
printf '%s\n' "$result" >"$ATTEMPT/.result.tmp" || fail
chmod 600 -- "$ATTEMPT/.result.tmp" || fail
mv -n -- "$ATTEMPT/.result.tmp" "$ATTEMPT/result" || fail
[[ -f "$ATTEMPT/result" && ! -L "$ATTEMPT/result" && "$(stat -c %u:%a -- "$ATTEMPT/result")" == "$(id -u):600" ]] || fail
printf '%s\n' "$result"
[[ "$result" == P8_INVENTORY_WRAPPER_PASS ]]
