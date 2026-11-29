#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null

p8_v10_diagnostic_classify() {
  local input="$1" line state=0 stage='' terminal='' cleanup='' count=0
  [[ -f "$input" && ! -L "$input" && "$(stat -c %s -- "$input")" -le 8192 ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }
  while IFS= read -r line || [[ -n "$line" ]]; do
    count=$((count+${#line}+1)); (( count <= 8192 )) || { printf '%s\n' DIAGNOSTIC_V10_CAPPED; return; }
    case "$line" in
      'P8_DIAG_V10 P7_SELF_TEST_PASS') [[ $state == 0 ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; state=1 ;;
      'P8_DIAG_V10 SESSION_PASS') [[ $state == 1 ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; state=2 ;;
      'P8_DIAG_V10 PROPOSED_SA_ABSENT'|'P8_DIAG_V10 PROPOSED_SA_PRESENT') [[ $state == 2 ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; state=3 ;;
      'P8_DIAG_V10 STAGE_P8_COUNTS') [[ $state == 3 && -z "$stage" && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; stage=P8_COUNTS ;;
      'P8_DIAG_V10 STAGE_P7_BINDING') [[ $stage == P8_COUNTS && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; stage=P7_BINDING ;;
      'P8_DIAG_V10 STAGE_P6_SCANNER_REVISION') [[ $stage == P7_BINDING && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; stage=P6_SCANNER_REVISION ;;
      'P8_DIAG_V10 STAGE_P6_SCANNER_TRAFFIC') [[ $stage == P6_SCANNER_REVISION && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; stage=P6_SCANNER_TRAFFIC ;;
      'P8_DIAG_V10 STAGE_P6_CVD_SCHEDULER') [[ $stage == P6_SCANNER_TRAFFIC && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; stage=P6_CVD_SCHEDULER ;;
      'P8_DIAG_V10 STAGE_P6_EVENTARC') [[ $stage == P6_CVD_SCHEDULER && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; stage=P6_EVENTARC ;;
      'P8_DIAG_V10 STAGE_API_CHECKS') [[ $stage == P6_EVENTARC && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; stage=API_CHECKS ;;
      'P8_DIAG_V10 STAGE_IAM_COUNTS') [[ $stage == API_CHECKS && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; stage=IAM_COUNTS ;;
      'P8_DIAG_V10 STAGE_MANIFEST') [[ $stage == IAM_COUNTS && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; stage=MANIFEST ;;
      'P8_DIAG_V10 FAIL_STARTUP') [[ $state == 0 && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; terminal=DIAGNOSTIC_V10_COMPLETE_FAIL_STARTUP ;;
      'P8_DIAG_V10 FAIL_P7_SELF_TEST') [[ $state == 0 && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; terminal=DIAGNOSTIC_V10_COMPLETE_FAIL_P7_SELF_TEST ;;
      'P8_DIAG_V10 FAIL_SESSION') [[ $state == 1 && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; terminal=DIAGNOSTIC_V10_COMPLETE_FAIL_SESSION ;;
      'P8_DIAG_V10 FAIL_PROPOSED_SA') [[ $state == 2 && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; terminal=DIAGNOSTIC_V10_COMPLETE_FAIL_PROPOSED_SA ;;
      'P8_DIAG_V10 FAIL_INFRASTRUCTURE') [[ $state == 3 && -z "$stage" && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; terminal=DIAGNOSTIC_V10_COMPLETE_FAIL_INFRASTRUCTURE ;;
      'P8_DIAG_V10 FAIL_P6_CVD_SCHEDULER_PROCESS') [[ $state == 3 && $stage == P6_CVD_SCHEDULER && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; terminal=DIAGNOSTIC_V10_COMPLETE_FAIL_P6_CVD_SCHEDULER_PROCESS ;;
      'P8_DIAG_V10 FAIL_P6_EVENTARC_PROCESS') [[ $state == 3 && $stage == P6_EVENTARC && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; terminal=DIAGNOSTIC_V10_COMPLETE_FAIL_P6_EVENTARC_PROCESS ;;
      'P8_DIAG_V10 FAIL_P6_EVENTARC_DRIFT') [[ $state == 3 && $stage == P6_EVENTARC && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; terminal=DIAGNOSTIC_V10_COMPLETE_FAIL_P6_EVENTARC_DRIFT ;;
      'P8_DIAG_V10 FAIL_P6_CVD_SCHEDULER_DRIFT') [[ $state == 3 && $stage == P6_CVD_SCHEDULER && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; terminal=DIAGNOSTIC_V10_COMPLETE_FAIL_P6_CVD_SCHEDULER_DRIFT ;;
      'P8_DIAG_V10 FAIL_PROCESSING') [[ $state == 3 && -n "$stage" && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; terminal="DIAGNOSTIC_V10_COMPLETE_FAIL_${stage}" ;;
      'P8_DIAG_V10 FAIL_FINAL_OUTPUT') [[ $stage == MANIFEST && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; terminal=DIAGNOSTIC_V10_COMPLETE_FAIL_FINAL_OUTPUT ;;
      'P8_DIAG_V10 SOURCE_SUCCESS') [[ $stage == MANIFEST && -z "$terminal" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; terminal=DIAGNOSTIC_V10_COMPLETE_SUCCESS ;;
      'P8_DIAG_V10 CLEANUP_PASS') [[ -n "$terminal" && -z "$cleanup" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; cleanup=PASS ;;
      'P8_DIAG_V10 CLEANUP_FAIL') [[ -z "$cleanup" ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; return; }; cleanup=FAIL ;;
      *) printf '%s\n' DIAGNOSTIC_V10_INVALID; return ;;
    esac
  done <"$input"
  [[ $cleanup != FAIL ]] || { printf '%s\n' DIAGNOSTIC_V10_CLEANUP_FAILED; return; }
  [[ -n "$terminal" && $cleanup == PASS ]] && { printf '%s\n' "$terminal"; return; }
  [[ $count == 0 ]] && printf '%s\n' DIAGNOSTIC_V10_EMPTY || printf '%s\n' DIAGNOSTIC_V10_INCOMPLETE
}

[[ $# == 1 ]] || { printf '%s\n' DIAGNOSTIC_V10_INVALID; exit 1; }
p8_v10_diagnostic_classify "$1"
