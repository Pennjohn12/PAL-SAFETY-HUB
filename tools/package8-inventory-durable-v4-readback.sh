#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null
readonly EVIDENCE='/home/jvpanettiere/.pal-p8-inventory-evidence-v4-96356ac'
readonly PARSER='/home/jvpanettiere/pal-p8-inventory-output-parser-upload.sh'
readonly PARSER_SHA='609e74dc5551d3777fd9c09a95c05f55c996b71600ca0f01baa88ed76e0321f0'
fixed() { printf '%s\n' "$1"; [[ "$1" == PASS ]]; }
owned_file() { [[ -f "$1" && ! -L "$1" && "$(realpath -e -- "$1")" == "$1" && "$(stat -c %u:%a -- "$1")" == "$(id -u):600" ]]; }
[[ -e "$EVIDENCE" || -L "$EVIDENCE" ]] || { printf '%s\n' NOT_STARTED; exit 0; }
owned_file "$PARSER" && [[ "$(sha256sum -- "$PARSER"|cut -d' ' -f1)" == "$PARSER_SHA" ]] || { fixed INCOMPLETE; exit; }
[[ -d "$EVIDENCE" && ! -L "$EVIDENCE" && "$(realpath -e -- "$EVIDENCE")" == "$EVIDENCE" && "$(stat -c %u:%a -- "$EVIDENCE")" == "$(id -u):700" ]] || { fixed INCOMPLETE; exit; }
shopt -s nullglob dotglob; files=("$EVIDENCE"/*); shopt -u nullglob dotglob; [[ ${#files[@]} -eq 8 ]] || { fixed INCOMPLETE; exit; }
for n in STARTED stage stdout stderr diagnostic.raw diagnostic result cleanup; do owned_file "$EVIDENCE/$n" || { fixed INCOMPLETE; exit; }; done
[[ "$(<"$EVIDENCE/STARTED")" == STARTED && "$(<"$EVIDENCE/stage")" == COMPLETE && "$(<"$EVIDENCE/cleanup")" == INVENTORY_EVIDENCE_CLEANUP_PASS ]] || { fixed INCOMPLETE; exit; }
[[ "$(stat -c %s -- "$EVIDENCE/stdout")" -le 65536 && "$(stat -c %s -- "$EVIDENCE/stderr")" -le 65536 && "$(stat -c %s -- "$EVIDENCE/diagnostic.raw")" -le 8192 ]] || { fixed INCOMPLETE; exit; }
if [[ "$(<"$EVIDENCE/result")" == P8_INVENTORY_V4_PASS && "$(<"$EVIDENCE/diagnostic")" == DIAGNOSTIC_V4_COMPLETE_SUCCESS && ! -s "$EVIDENCE/stderr" ]] && [[ "$(/usr/bin/bash "$PARSER" "$EVIDENCE/stdout")" == P8_INVENTORY_PARSE_PASS ]]; then printf '%s\n' PASS; /usr/bin/cat -- "$EVIDENCE/stdout"; elif [[ "$(<"$EVIDENCE/result")" == P8_INVENTORY_V4_FAIL ]]; then fixed FAIL; else fixed INCOMPLETE; fi
