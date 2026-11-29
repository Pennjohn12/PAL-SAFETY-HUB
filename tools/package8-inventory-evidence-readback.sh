#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null
readonly ATTEMPT='/tmp/pal-p8-inventory-result-1f549e7'
readonly PARSER='/home/jvpanettiere/pal-p8-inventory-output-parser-upload.sh'
readonly PARSER_SHA='609e74dc5551d3777fd9c09a95c05f55c996b71600ca0f01baa88ed76e0321f0'
fixed() { printf '%s\n' "$1"; [[ "$1" == PASS ]]; }
[[ -e "$ATTEMPT" || -L "$ATTEMPT" ]] || { printf '%s\n' NOT_STARTED; exit 0; }
[[ -f "$PARSER" && ! -L "$PARSER" && "$(realpath -e -- "$PARSER")" == "$PARSER" && "$(stat -c %u:%a -- "$PARSER")" == "$(id -u):600" && "$(sha256sum -- "$PARSER"|cut -d' ' -f1)" == "$PARSER_SHA" ]] || { fixed INCOMPLETE; exit; }
[[ -d "$ATTEMPT" && ! -L "$ATTEMPT" && "$(realpath -e -- "$ATTEMPT")" == "$ATTEMPT" && "$(stat -c %u:%a -- "$ATTEMPT")" == "$(id -u):700" ]] || { fixed INCOMPLETE; exit; }
shopt -s nullglob dotglob; files=("$ATTEMPT"/*); shopt -u nullglob dotglob
[[ ${#files[@]} -eq 4 ]] || { fixed INCOMPLETE; exit; }
for n in STARTED stdout stderr result; do f="$ATTEMPT/$n"; [[ -f "$f" && ! -L "$f" && "$(realpath -e -- "$f")" == "$f" && "$(stat -c %u:%a -- "$f")" == "$(id -u):600" ]] || { fixed INCOMPLETE; exit; }; done
[[ "$(<"$ATTEMPT/STARTED")" == STARTED && "$(stat -c %s -- "$ATTEMPT/STARTED")" == 8 ]] || { fixed INCOMPLETE; exit; }
[[ "$(stat -c %s -- "$ATTEMPT/stdout")" -le 65536 && "$(stat -c %s -- "$ATTEMPT/stderr")" -le 65536 ]] || { fixed INCOMPLETE; exit; }
if [[ "$(<"$ATTEMPT/result")" == P8_INVENTORY_WRAPPER_PASS && "$(stat -c %s -- "$ATTEMPT/result")" == 26 && ! -s "$ATTEMPT/stderr" ]] && [[ "$(/usr/bin/bash "$PARSER" "$ATTEMPT/stdout")" == P8_INVENTORY_PARSE_PASS ]]; then
  printf '%s\n' PASS
  /usr/bin/cat -- "$ATTEMPT/stdout"
elif [[ "$(<"$ATTEMPT/result")" == P8_INVENTORY_WRAPPER_FAIL && "$(stat -c %s -- "$ATTEMPT/result")" == 26 ]]; then
  fixed FAIL
else
  fixed INCOMPLETE
fi
