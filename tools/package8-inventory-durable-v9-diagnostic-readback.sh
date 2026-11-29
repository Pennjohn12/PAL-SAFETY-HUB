#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null
readonly EVIDENCE='/home/jvpanettiere/.pal-p8-inventory-evidence-v9-ed7ca0f'
readonly DIAGNOSTIC='/home/jvpanettiere/pal-p8-inventory-diagnostic-protocol-v9.sh'
readonly DIAGNOSTIC_V9_SHA='2bca72b72e1fcc002f332a9d1d94ab26ebeb4d5ecd6133ed6cb44ff134cd9a58'
fixed() { case "$1" in NOT_STARTED|INCOMPLETE|DIAGNOSTIC_V9_COMPLETE_SUCCESS|DIAGNOSTIC_V9_COMPLETE_FAIL_STARTUP|DIAGNOSTIC_V9_COMPLETE_FAIL_P7_SELF_TEST|DIAGNOSTIC_V9_COMPLETE_FAIL_SESSION|DIAGNOSTIC_V9_COMPLETE_FAIL_PROPOSED_SA|DIAGNOSTIC_V9_COMPLETE_FAIL_INFRASTRUCTURE|DIAGNOSTIC_V9_COMPLETE_FAIL_P8_COUNTS|DIAGNOSTIC_V9_COMPLETE_FAIL_P7_BINDING|DIAGNOSTIC_V9_COMPLETE_FAIL_P6_SCANNER_REVISION|DIAGNOSTIC_V9_COMPLETE_FAIL_P6_SCANNER_TRAFFIC|DIAGNOSTIC_V9_COMPLETE_FAIL_P6_CVD_SCHEDULER_PROCESS|DIAGNOSTIC_V9_COMPLETE_FAIL_P6_CVD_SCHEDULER_DRIFT|DIAGNOSTIC_V9_COMPLETE_FAIL_P6_CVD_SCHEDULER|DIAGNOSTIC_V9_COMPLETE_FAIL_P6_EVENTARC_PROCESS|DIAGNOSTIC_V9_COMPLETE_FAIL_P6_EVENTARC_DRIFT|DIAGNOSTIC_V9_COMPLETE_FAIL_P6_EVENTARC|DIAGNOSTIC_V9_COMPLETE_FAIL_API_CHECKS|DIAGNOSTIC_V9_COMPLETE_FAIL_IAM_COUNTS|DIAGNOSTIC_V9_COMPLETE_FAIL_MANIFEST|DIAGNOSTIC_V9_COMPLETE_FAIL_FINAL_OUTPUT|DIAGNOSTIC_V9_CLEANUP_FAILED|DIAGNOSTIC_V9_INCOMPLETE|DIAGNOSTIC_V9_EMPTY|DIAGNOSTIC_V9_INVALID|DIAGNOSTIC_V9_CAPPED) printf '%s\n' "$1";; *) printf '%s\n' INCOMPLETE;; esac; }
owned_file() { [[ -f "$1" && ! -L "$1" && "$(realpath -e -- "$1")" == "$1" && "$(stat -c %u:%a -- "$1")" == "$(id -u):600" ]]; }
[[ -e "$EVIDENCE" || -L "$EVIDENCE" ]] || { fixed NOT_STARTED; exit 0; }
owned_file "$DIAGNOSTIC" && [[ "$(sha256sum -- "$DIAGNOSTIC"|cut -d' ' -f1)" == "$DIAGNOSTIC_V9_SHA" ]] || { fixed INCOMPLETE; exit 1; }
[[ -d "$EVIDENCE" && ! -L "$EVIDENCE" && "$(realpath -e -- "$EVIDENCE")" == "$EVIDENCE" && "$(stat -c %u:%a -- "$EVIDENCE")" == "$(id -u):700" ]] || { fixed INCOMPLETE; exit 1; }
shopt -s nullglob dotglob; files=("$EVIDENCE"/*); shopt -u nullglob dotglob; [[ ${#files[@]} -eq 8 ]] || { fixed INCOMPLETE; exit 1; }
for n in STARTED stage stdout stderr diagnostic.raw diagnostic result cleanup; do owned_file "$EVIDENCE/$n" || { fixed INCOMPLETE; exit 1; }; done
[[ "$(<"$EVIDENCE/stage")" == COMPLETE && "$(<"$EVIDENCE/cleanup")" == INVENTORY_EVIDENCE_CLEANUP_PASS && "$(stat -c %s -- "$EVIDENCE/diagnostic.raw")" -le 8192 ]] || { fixed INCOMPLETE; exit 1; }
recomputed=$(/usr/bin/bash "$DIAGNOSTIC" "$EVIDENCE/diagnostic.raw") || { fixed INCOMPLETE; exit 1; }
[[ "$recomputed" == "$(<"$EVIDENCE/diagnostic")" ]] || { fixed INCOMPLETE; exit 1; }
fixed "$recomputed"
