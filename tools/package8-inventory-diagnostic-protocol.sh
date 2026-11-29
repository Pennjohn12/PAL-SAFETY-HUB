#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null

readonly P8_DIAGNOSTIC_LIMIT=8192

p8_diagnostic_classify() {
  local input=${1-} size event index=0 state=0 terminal=''
  local -a events
  [[ -f "$input" && ! -L "$input" && "$(realpath -e -- "$input")" == "$input" ]] || { printf '%s\n' DIAGNOSTIC_INVALID; return; }
  size=$(stat -c %s -- "$input") || { printf '%s\n' DIAGNOSTIC_INVALID; return; }
  [[ "$size" =~ ^[0-9]+$ ]] || { printf '%s\n' DIAGNOSTIC_INVALID; return; }
  (( size < P8_DIAGNOSTIC_LIMIT )) || { printf '%s\n' DIAGNOSTIC_CAPPED; return; }
  mapfile -t events <"$input" || { printf '%s\n' DIAGNOSTIC_INVALID; return; }
  (( ${#events[@]} > 0 )) || { printf '%s\n' DIAGNOSTIC_EMPTY; return; }
  for event in "${events[@]}"; do
    [[ "$event" =~ ^P8_DIAG\ (P7_SELF_TEST_PASS|SESSION_PASS|PROPOSED_SA_(ABSENT|PRESENT)|FAIL_(STARTUP|P7_SELF_TEST|SESSION|PROPOSED_SA|INFRASTRUCTURE|PROCESSING|FINAL_OUTPUT)|SOURCE_SUCCESS|CLEANUP_(PASS|FAIL))$ ]] || { printf '%s\n' DIAGNOSTIC_INVALID; return; }
  done
  if [[ "${events[$index]-}" == 'P8_DIAG P7_SELF_TEST_PASS' ]]; then state=1; index=$((index + 1)); fi
  if [[ "${events[$index]-}" == 'P8_DIAG SESSION_PASS' ]]; then
    (( state == 1 )) || { printf '%s\n' DIAGNOSTIC_INVALID; return; }
    state=2; index=$((index + 1))
  fi
  if [[ "${events[$index]-}" == 'P8_DIAG PROPOSED_SA_ABSENT' || "${events[$index]-}" == 'P8_DIAG PROPOSED_SA_PRESENT' ]]; then
    (( state == 2 )) || { printf '%s\n' DIAGNOSTIC_INVALID; return; }
    state=3; index=$((index + 1))
  fi
  case "${events[$index]-}" in
    'P8_DIAG FAIL_STARTUP') (( state == 0 )) || { printf '%s\n' DIAGNOSTIC_INVALID; return; }; terminal=DIAGNOSTIC_COMPLETE_FAIL_STARTUP ;;
    'P8_DIAG FAIL_P7_SELF_TEST') (( state == 0 )) || { printf '%s\n' DIAGNOSTIC_INVALID; return; }; terminal=DIAGNOSTIC_COMPLETE_FAIL_P7_SELF_TEST ;;
    'P8_DIAG FAIL_SESSION') (( state == 1 )) || { printf '%s\n' DIAGNOSTIC_INVALID; return; }; terminal=DIAGNOSTIC_COMPLETE_FAIL_SESSION ;;
    'P8_DIAG FAIL_PROPOSED_SA') (( state == 2 )) || { printf '%s\n' DIAGNOSTIC_INVALID; return; }; terminal=DIAGNOSTIC_COMPLETE_FAIL_PROPOSED_SA ;;
    'P8_DIAG FAIL_INFRASTRUCTURE') (( state == 3 )) || { printf '%s\n' DIAGNOSTIC_INVALID; return; }; terminal=DIAGNOSTIC_COMPLETE_FAIL_INFRASTRUCTURE ;;
    'P8_DIAG FAIL_PROCESSING') (( state == 3 )) || { printf '%s\n' DIAGNOSTIC_INVALID; return; }; terminal=DIAGNOSTIC_COMPLETE_FAIL_PROCESSING ;;
    'P8_DIAG FAIL_FINAL_OUTPUT') (( state == 3 )) || { printf '%s\n' DIAGNOSTIC_INVALID; return; }; terminal=DIAGNOSTIC_COMPLETE_FAIL_FINAL_OUTPUT ;;
  esac
  if [[ -n "$terminal" ]]; then index=$((index + 1));
  elif [[ "${events[$index]-}" == 'P8_DIAG SOURCE_SUCCESS' ]]; then
    (( state == 3 )) || { printf '%s\n' DIAGNOSTIC_INVALID; return; }
    terminal=SOURCE_SUCCESS; index=$((index + 1))
  fi
  if [[ "${events[$index]-}" == 'P8_DIAG CLEANUP_FAIL' ]]; then
    (( index + 1 == ${#events[@]} )) || { printf '%s\n' DIAGNOSTIC_INVALID; return; }
    printf '%s\n' DIAGNOSTIC_CLEANUP_FAILED; return
  fi
  [[ "${events[$index]-}" == 'P8_DIAG CLEANUP_PASS' && $((index + 1)) -eq ${#events[@]} ]] || { printf '%s\n' DIAGNOSTIC_INVALID; return; }
  case "$terminal" in
    SOURCE_SUCCESS) printf '%s\n' DIAGNOSTIC_COMPLETE_SUCCESS ;;
    DIAGNOSTIC_COMPLETE_FAIL_STARTUP) printf '%s\n' DIAGNOSTIC_COMPLETE_FAIL_STARTUP ;;
    DIAGNOSTIC_COMPLETE_FAIL_P7_SELF_TEST) printf '%s\n' DIAGNOSTIC_COMPLETE_FAIL_P7_SELF_TEST ;;
    DIAGNOSTIC_COMPLETE_FAIL_SESSION) printf '%s\n' DIAGNOSTIC_COMPLETE_FAIL_SESSION ;;
    DIAGNOSTIC_COMPLETE_FAIL_PROPOSED_SA) printf '%s\n' DIAGNOSTIC_COMPLETE_FAIL_PROPOSED_SA ;;
    DIAGNOSTIC_COMPLETE_FAIL_INFRASTRUCTURE) printf '%s\n' DIAGNOSTIC_COMPLETE_FAIL_INFRASTRUCTURE ;;
    DIAGNOSTIC_COMPLETE_FAIL_PROCESSING) printf '%s\n' DIAGNOSTIC_COMPLETE_FAIL_PROCESSING ;;
    DIAGNOSTIC_COMPLETE_FAIL_FINAL_OUTPUT) printf '%s\n' DIAGNOSTIC_COMPLETE_FAIL_FINAL_OUTPUT ;;
    '') case "$state" in 0) printf '%s\n' DIAGNOSTIC_PARTIAL_BEFORE_P7;; 1) printf '%s\n' DIAGNOSTIC_PARTIAL_AFTER_P7;; 2) printf '%s\n' DIAGNOSTIC_PARTIAL_AFTER_SESSION;; 3) printf '%s\n' DIAGNOSTIC_PARTIAL_AFTER_PROPOSED_SA;; *) printf '%s\n' DIAGNOSTIC_INVALID;; esac ;;
    *) printf '%s\n' DIAGNOSTIC_INVALID ;;
  esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  [[ $# -eq 1 ]] || { printf '%s\n' DIAGNOSTIC_INVALID; exit 0; }
  p8_diagnostic_classify "$1"
fi
