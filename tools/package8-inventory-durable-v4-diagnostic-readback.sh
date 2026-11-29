#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null
readonly EVIDENCE='/home/jvpanettiere/.pal-p8-inventory-evidence-v4-96356ac'
readonly DIAGNOSTIC='/home/jvpanettiere/pal-p8-inventory-diagnostic-protocol-v4.sh'
readonly DIAGNOSTIC_V4_SHA='15795b93086401848e535f3bd52a9eef5b1fd6b622b6390b5538d2f521a3f648'
fixed() { case "$1" in NOT_STARTED|INCOMPLETE|DIAGNOSTIC_V4_COMPLETE_SUCCESS|DIAGNOSTIC_V4_COMPLETE_FAIL_STARTUP|DIAGNOSTIC_V4_COMPLETE_FAIL_P7_SELF_TEST|DIAGNOSTIC_V4_COMPLETE_FAIL_SESSION|DIAGNOSTIC_V4_COMPLETE_FAIL_PROPOSED_SA|DIAGNOSTIC_V4_COMPLETE_FAIL_INFRASTRUCTURE|DIAGNOSTIC_V4_COMPLETE_FAIL_P8_COUNTS|DIAGNOSTIC_V4_COMPLETE_FAIL_P7_BINDING|DIAGNOSTIC_V4_COMPLETE_FAIL_P6_SCANNER_REVISION|DIAGNOSTIC_V4_COMPLETE_FAIL_P6_SCANNER_TRAFFIC|DIAGNOSTIC_V4_COMPLETE_FAIL_P6_SCHEDULER|DIAGNOSTIC_V4_COMPLETE_FAIL_P6_EVENTARC|DIAGNOSTIC_V4_COMPLETE_FAIL_API_CHECKS|DIAGNOSTIC_V4_COMPLETE_FAIL_IAM_COUNTS|DIAGNOSTIC_V4_COMPLETE_FAIL_MANIFEST|DIAGNOSTIC_V4_COMPLETE_FAIL_FINAL_OUTPUT|DIAGNOSTIC_V4_CLEANUP_FAILED|DIAGNOSTIC_V4_INCOMPLETE|DIAGNOSTIC_V4_EMPTY|DIAGNOSTIC_V4_INVALID|DIAGNOSTIC_V4_CAPPED) printf '%s\n' "$1";; *) printf '%s\n' INCOMPLETE;; esac; }
owned_file() { [[ -f "$1" && ! -L "$1" && "$(realpath -e -- "$1")" == "$1" && "$(stat -c %u:%a -- "$1")" == "$(id -u):600" ]]; }
[[ -e "$EVIDENCE" || -L "$EVIDENCE" ]] || { fixed NOT_STARTED; exit 0; }
owned_file "$DIAGNOSTIC" && [[ "$(sha256sum -- "$DIAGNOSTIC"|cut -d' ' -f1)" == "$DIAGNOSTIC_V4_SHA" ]] || { fixed INCOMPLETE; exit 1; }
[[ -d "$EVIDENCE" && ! -L "$EVIDENCE" && "$(realpath -e -- "$EVIDENCE")" == "$EVIDENCE" && "$(stat -c %u:%a -- "$EVIDENCE")" == "$(id -u):700" ]] || { fixed INCOMPLETE; exit 1; }
shopt -s nullglob dotglob; files=("$EVIDENCE"/*); shopt -u nullglob dotglob; [[ ${#files[@]} -eq 8 ]] || { fixed INCOMPLETE; exit 1; }
for n in STARTED stage stdout stderr diagnostic.raw diagnostic result cleanup; do owned_file "$EVIDENCE/$n" || { fixed INCOMPLETE; exit 1; }; done
[[ "$(<"$EVIDENCE/stage")" == COMPLETE && "$(<"$EVIDENCE/cleanup")" == INVENTORY_EVIDENCE_CLEANUP_PASS && "$(stat -c %s -- "$EVIDENCE/diagnostic.raw")" -le 8192 ]] || { fixed INCOMPLETE; exit 1; }
recomputed=$(/usr/bin/bash "$DIAGNOSTIC" "$EVIDENCE/diagnostic.raw") || { fixed INCOMPLETE; exit 1; }
[[ "$recomputed" == "$(<"$EVIDENCE/diagnostic")" ]] || { fixed INCOMPLETE; exit 1; }
fixed "$recomputed"
