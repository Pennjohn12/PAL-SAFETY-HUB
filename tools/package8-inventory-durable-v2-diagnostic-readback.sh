#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null
readonly EVIDENCE='/home/jvpanettiere/.pal-p8-inventory-evidence-v2-6893b6a'
readonly DIAGNOSTIC='/home/jvpanettiere/pal-p8-inventory-diagnostic-protocol-v2.sh'
readonly DIAGNOSTIC_SHA='3bdf076bd828f9c9c313f470a8725e89e4fe90ed918f9a601bcf73618d0f07b0'
fixed() { case "$1" in NOT_STARTED|INCOMPLETE|DIAGNOSTIC_COMPLETE_SUCCESS|DIAGNOSTIC_COMPLETE_FAIL_STARTUP|DIAGNOSTIC_COMPLETE_FAIL_P7_SELF_TEST|DIAGNOSTIC_COMPLETE_FAIL_SESSION|DIAGNOSTIC_COMPLETE_FAIL_PROPOSED_SA|DIAGNOSTIC_COMPLETE_FAIL_INFRASTRUCTURE|DIAGNOSTIC_COMPLETE_FAIL_PROCESSING|DIAGNOSTIC_COMPLETE_FAIL_FINAL_OUTPUT|DIAGNOSTIC_CLEANUP_FAILED|DIAGNOSTIC_PARTIAL_BEFORE_P7|DIAGNOSTIC_PARTIAL_AFTER_P7|DIAGNOSTIC_PARTIAL_AFTER_SESSION|DIAGNOSTIC_PARTIAL_AFTER_PROPOSED_SA|DIAGNOSTIC_EMPTY|DIAGNOSTIC_INVALID|DIAGNOSTIC_CAPPED) printf '%s\n' "$1";; *) printf '%s\n' INCOMPLETE;; esac; }
owned_file() { [[ -f "$1" && ! -L "$1" && "$(realpath -e -- "$1")" == "$1" && "$(stat -c %u:%a -- "$1")" == "$(id -u):600" ]]; }
[[ -e "$EVIDENCE" || -L "$EVIDENCE" ]] || { fixed NOT_STARTED; exit 0; }
owned_file "$DIAGNOSTIC" && [[ "$(sha256sum -- "$DIAGNOSTIC"|cut -d' ' -f1)" == "$DIAGNOSTIC_SHA" ]] || { fixed INCOMPLETE; exit 1; }
[[ -d "$EVIDENCE" && ! -L "$EVIDENCE" && "$(realpath -e -- "$EVIDENCE")" == "$EVIDENCE" && "$(stat -c %u:%a -- "$EVIDENCE")" == "$(id -u):700" ]] || { fixed INCOMPLETE; exit 1; }
shopt -s nullglob dotglob; files=("$EVIDENCE"/*); shopt -u nullglob dotglob; [[ ${#files[@]} -eq 8 ]] || { fixed INCOMPLETE; exit 1; }
for n in STARTED stage stdout stderr diagnostic.raw diagnostic result cleanup; do owned_file "$EVIDENCE/$n" || { fixed INCOMPLETE; exit 1; }; done
[[ "$(<"$EVIDENCE/stage")" == COMPLETE && "$(<"$EVIDENCE/cleanup")" == INVENTORY_EVIDENCE_CLEANUP_PASS && "$(stat -c %s -- "$EVIDENCE/diagnostic.raw")" -le 8192 ]] || { fixed INCOMPLETE; exit 1; }
recomputed=$(/usr/bin/bash "$DIAGNOSTIC" "$EVIDENCE/diagnostic.raw") || { fixed INCOMPLETE; exit 1; }
[[ "$recomputed" == "$(<"$EVIDENCE/diagnostic")" ]] || { fixed INCOMPLETE; exit 1; }
fixed "$recomputed"
