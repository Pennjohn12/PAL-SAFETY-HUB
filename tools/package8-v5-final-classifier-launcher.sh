#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null
readonly SOURCE='/home/jvpanettiere/pal-p8-v5-preserved-evidence-classifier-parserfix-upload.sh'
readonly DEST='/home/jvpanettiere/pal-p8-v5-preserved-evidence-classifier-parserfix-final.sh'
readonly OUTPUT='/home/jvpanettiere/pal-p8-v5-preserved-evidence-classifier-parserfix-final.stdout'
readonly ERROR='/home/jvpanettiere/pal-p8-v5-preserved-evidence-classifier-parserfix-final.stderr'
readonly CONTROL='/home/jvpanettiere/.pal-p8-v5-orchestration-evidence-c7319af'
readonly EVIDENCE='/home/jvpanettiere/.pal-p8-inventory-evidence-v5-a5187de'
readonly EXPECTED_SIZE='10200'
readonly EXPECTED_SHA='94abb6b092d474e3dd8518217ee6138b6a32d9d763c44f6a32e56f16f7eb27ba'
readonly -a CONTROL_NAMES=(wrapper.invoked wrapper.stdout wrapper.stderr wrapper.exit full.invoked full.stdout full.stderr full.exit diagnostic.invoked diagnostic.stdout diagnostic.stderr diagnostic.exit)
readonly -a EVIDENCE_NAMES=(STARTED stage stdout stderr diagnostic.raw diagnostic result cleanup)
readonly -a COMPONENTS=(
 '/home/jvpanettiere/pal-p8-inventory-diagnostic-protocol-v5.sh|4476|d35310b59cb1ac2cd618dfba6335588fb7450ed3293e96ba4f968e4e4bcf05d6'
 '/home/jvpanettiere/pal-p8-inventory-output-parser-upload.sh|3561|609e74dc5551d3777fd9c09a95c05f55c996b71600ca0f01baa88ed76e0321f0'
 '/home/jvpanettiere/pal-p8-staging-readonly-inventory-v5.sh|44069|9969103e2c9dda18a854cffb210f36e064db918dc0f8753c843cb13511ae61cd'
 '/home/jvpanettiere/pal-p8-inventory-durable-v5-wrapper-c7319af.sh|11259|b1977d5297a75f73641f73585492b12147455d85a706a7da67cb9a0c0539508a'
 '/home/jvpanettiere/pal-p8-inventory-durable-v5-readback-c7319af.sh|1917|1cbe86df7dec9d98224e6fdb029df9fc5e2ef8bc26e7381204725ca341676fdd'
 '/home/jvpanettiere/pal-p8-inventory-durable-v5-diagnostic-readback-c7319af.sh|2384|333ea15734d72d4f360da5a7d6ca1adc750c74ea72cd031996773696a818746f'
)
launcher_stage='ARGUMENTS'; launcher_done=0
fail(){ trap - ERR EXIT; printf 'P8_V5_FINAL_FAIL|STAGE_%s|REASON_%s\n' "$launcher_stage" "$1"; exit 1; }
on_err(){ fail INTERNAL; }; on_exit(){ [[ $launcher_done == 1 ]] || fail INCOMPLETE; }
trap on_err ERR; trap on_exit EXIT
sha(){ /usr/bin/sha256sum -- "$1" | /usr/bin/cut -d' ' -f1; }
exact_script(){ [[ -f "$1" && ! -L "$1" && "$(/usr/bin/realpath -e -- "$1")" == "$1" && "$(/usr/bin/stat -c %u:%a:%s -- "$1")" == "$(/usr/bin/id -u):600:$2" && "$(sha "$1")" == "$3" && "$(LC_ALL=C /usr/bin/tr -cd '\r' <"$1" | /usr/bin/wc -c | /usr/bin/tr -d '[:space:]')" == 0 ]] && /usr/bin/bash -n "$1"; }
exact_root(){ [[ -d "$1" && ! -L "$1" && "$(/usr/bin/realpath -e -- "$1")" == "$1" && "$(/usr/bin/stat -c %u:%a -- "$1")" == "$(/usr/bin/id -u):700" ]]; }
exact_member(){ [[ -f "$1" && ! -L "$1" && "$(/usr/bin/realpath -e -- "$1")" == "$1" && "$(/usr/bin/stat -c %u:%a -- "$1")" == "$(/usr/bin/id -u):600" ]]; }
schema(){ local root="$1"; shift; local -a actual expected=("$@"); shopt -s nullglob dotglob; actual=("$root"/*); shopt -u nullglob dotglob; [[ ${#actual[@]} == ${#expected[@]} ]] || return 1; local path name found; for path in "${actual[@]}"; do found=0; for name in "${expected[@]}"; do [[ "$path" == "$root/$name" ]] && found=1; done; [[ $found == 1 ]] || return 1; done; }
snapshot(){ local root name item path size hash; { for root in "$CONTROL" "$EVIDENCE"; do /usr/bin/stat -c '%F|%u|%a|%s|%Y|%Z' -- "$root" || return 1; done; for name in "${CONTROL_NAMES[@]}"; do path="$CONTROL/$name"; /usr/bin/stat -c '%F|%u|%a|%s|%Y|%Z' -- "$path" || return 1; sha "$path" || return 1; done; for name in "${EVIDENCE_NAMES[@]}"; do path="$EVIDENCE/$name"; /usr/bin/stat -c '%F|%u|%a|%s|%Y|%Z' -- "$path" || return 1; sha "$path" || return 1; done; for item in "${COMPONENTS[@]}"; do IFS='|' read -r path size hash <<<"$item"; /usr/bin/stat -c '%F|%u|%a|%s|%Y|%Z' -- "$path" || return 1; sha "$path" || return 1; done; /usr/bin/stat -c '%F|%u|%a|%s|%Y|%Z' -- "$SOURCE" || return 1; sha "$SOURCE" || return 1; } | /usr/bin/sha256sum | /usr/bin/cut -d' ' -f1; }
valid_result(){
  local value="$1" status="$2"
  case "$value:$status" in P8_V5_EVIDENCE_INCOMPLETE:1|P8_V5_EVIDENCE_CAPPED:1|P8_V5_EVIDENCE_MISMATCH:1) return 0;; esac
  case "$value:$status" in
    P8_V5_EVIDENCE_INVALID\|STAGE_ARGUMENTS\|REASON_NONZERO_ARGUMENTS:1|P8_V5_EVIDENCE_INVALID\|STAGE_TOOLS\|REASON_TOOL_MISSING:1|P8_V5_EVIDENCE_INVALID\|STAGE_CONTROL_INVOKED\|REASON_MARKER_FORMAT_OR_VALUE:1|P8_V5_EVIDENCE_INVALID\|STAGE_CONTROL_STDERR\|REASON_NONEMPTY:1|P8_V5_EVIDENCE_INVALID\|STAGE_WRAPPER_RECORD\|REASON_FORMAT_OR_PAIR:1|P8_V5_EVIDENCE_INVALID\|STAGE_FULL_RECORD\|REASON_FORMAT_OR_PAIR:1|P8_V5_EVIDENCE_INVALID\|STAGE_DIAGNOSTIC_RECORD\|REASON_FORMAT_OR_PAIR:1|P8_V5_EVIDENCE_INVALID\|STAGE_EVIDENCE_STARTED\|REASON_FORMAT_OR_VALUE:1|P8_V5_EVIDENCE_INVALID\|STAGE_EVIDENCE_STATE\|REASON_FORMAT_OR_VALUE:1|P8_V5_EVIDENCE_INVALID\|STAGE_PROTOCOL\|REASON_NONZERO_OR_OUTPUT_INVALID:1|P8_V5_EVIDENCE_INVALID\|STAGE_PARSER\|REASON_NONZERO_OR_OUTPUT_INVALID:1|P8_V5_EVIDENCE_INVALID\|STAGE_CONSISTENCY\|REASON_CROSS_LAYER_MISMATCH:1) return 0;;
  esac
  case "$value:$status" in
    P8_V5_EVIDENCE_CLASS\|WRAPPER_PASS_0\|FULL_PASS_0\|DIAGNOSTIC_V5_COMPLETE_SUCCESS_0\|PARSER_PASS\|CONSISTENT:0) return 0;;
    P8_V5_EVIDENCE_CLASS\|WRAPPER_FAIL_1\|FULL_FAIL_1\|DIAGNOSTIC_V5_COMPLETE_FAIL_STARTUP_0\|PARSER_FAIL\|CONSISTENT:0|P8_V5_EVIDENCE_CLASS\|WRAPPER_FAIL_1\|FULL_FAIL_1\|DIAGNOSTIC_V5_COMPLETE_FAIL_P7_SELF_TEST_0\|PARSER_FAIL\|CONSISTENT:0|P8_V5_EVIDENCE_CLASS\|WRAPPER_FAIL_1\|FULL_FAIL_1\|DIAGNOSTIC_V5_COMPLETE_FAIL_SESSION_0\|PARSER_FAIL\|CONSISTENT:0|P8_V5_EVIDENCE_CLASS\|WRAPPER_FAIL_1\|FULL_FAIL_1\|DIAGNOSTIC_V5_COMPLETE_FAIL_PROPOSED_SA_0\|PARSER_FAIL\|CONSISTENT:0|P8_V5_EVIDENCE_CLASS\|WRAPPER_FAIL_1\|FULL_FAIL_1\|DIAGNOSTIC_V5_COMPLETE_FAIL_INFRASTRUCTURE_0\|PARSER_FAIL\|CONSISTENT:0|P8_V5_EVIDENCE_CLASS\|WRAPPER_FAIL_1\|FULL_FAIL_1\|DIAGNOSTIC_V5_COMPLETE_FAIL_P8_COUNTS_0\|PARSER_FAIL\|CONSISTENT:0|P8_V5_EVIDENCE_CLASS\|WRAPPER_FAIL_1\|FULL_FAIL_1\|DIAGNOSTIC_V5_COMPLETE_FAIL_P7_BINDING_0\|PARSER_FAIL\|CONSISTENT:0|P8_V5_EVIDENCE_CLASS\|WRAPPER_FAIL_1\|FULL_FAIL_1\|DIAGNOSTIC_V5_COMPLETE_FAIL_P6_SCANNER_REVISION_0\|PARSER_FAIL\|CONSISTENT:0|P8_V5_EVIDENCE_CLASS\|WRAPPER_FAIL_1\|FULL_FAIL_1\|DIAGNOSTIC_V5_COMPLETE_FAIL_P6_SCANNER_TRAFFIC_0\|PARSER_FAIL\|CONSISTENT:0|P8_V5_EVIDENCE_CLASS\|WRAPPER_FAIL_1\|FULL_FAIL_1\|DIAGNOSTIC_V5_COMPLETE_FAIL_P6_SCHEDULER_0\|PARSER_FAIL\|CONSISTENT:0|P8_V5_EVIDENCE_CLASS\|WRAPPER_FAIL_1\|FULL_FAIL_1\|DIAGNOSTIC_V5_COMPLETE_FAIL_P6_EVENTARC_0\|PARSER_FAIL\|CONSISTENT:0|P8_V5_EVIDENCE_CLASS\|WRAPPER_FAIL_1\|FULL_FAIL_1\|DIAGNOSTIC_V5_COMPLETE_FAIL_API_CHECKS_0\|PARSER_FAIL\|CONSISTENT:0|P8_V5_EVIDENCE_CLASS\|WRAPPER_FAIL_1\|FULL_FAIL_1\|DIAGNOSTIC_V5_COMPLETE_FAIL_IAM_COUNTS_0\|PARSER_FAIL\|CONSISTENT:0|P8_V5_EVIDENCE_CLASS\|WRAPPER_FAIL_1\|FULL_FAIL_1\|DIAGNOSTIC_V5_COMPLETE_FAIL_MANIFEST_0\|PARSER_FAIL\|CONSISTENT:0|P8_V5_EVIDENCE_CLASS\|WRAPPER_FAIL_1\|FULL_FAIL_1\|DIAGNOSTIC_V5_COMPLETE_FAIL_FINAL_OUTPUT_0\|PARSER_FAIL\|CONSISTENT:0|P8_V5_EVIDENCE_CLASS\|WRAPPER_FAIL_1\|FULL_FAIL_1\|DIAGNOSTIC_V5_CLEANUP_FAILED_0\|PARSER_FAIL\|CONSISTENT:0|P8_V5_EVIDENCE_CLASS\|WRAPPER_FAIL_1\|FULL_FAIL_1\|DIAGNOSTIC_V5_INCOMPLETE_0\|PARSER_FAIL\|CONSISTENT:0|P8_V5_EVIDENCE_CLASS\|WRAPPER_FAIL_1\|FULL_FAIL_1\|DIAGNOSTIC_V5_EMPTY_0\|PARSER_FAIL\|CONSISTENT:0|P8_V5_EVIDENCE_CLASS\|WRAPPER_FAIL_1\|FULL_FAIL_1\|DIAGNOSTIC_V5_INVALID_0\|PARSER_FAIL\|CONSISTENT:0|P8_V5_EVIDENCE_CLASS\|WRAPPER_FAIL_1\|FULL_FAIL_1\|DIAGNOSTIC_V5_CAPPED_0\|PARSER_FAIL\|CONSISTENT:0) return 0;;
  esac
  return 1
}
[[ $# == 0 ]] || fail NONZERO_ARGUMENTS
launcher_stage='TOOLS'; for tool in /usr/bin/bash /usr/bin/cat /usr/bin/cut /usr/bin/id /usr/bin/realpath /usr/bin/sha256sum /usr/bin/stat /usr/bin/timeout /usr/bin/tr /usr/bin/wc; do [[ -x "$tool" ]] || fail TOOL_MISSING; done
launcher_stage='SOURCE_PREFLIGHT'; exact_script "$SOURCE" "$EXPECTED_SIZE" "$EXPECTED_SHA" || fail SOURCE_MISMATCH
source_before="$(/usr/bin/stat -c '%F|%u|%a|%s|%Y|%Z' -- "$SOURCE")|$(sha "$SOURCE")" || fail SOURCE_STAT
launcher_stage='DEST_ABSENCE'; [[ ! -e "$DEST" && ! -L "$DEST" && ! -e "$OUTPUT" && ! -L "$OUTPUT" && ! -e "$ERROR" && ! -L "$ERROR" ]] || fail DEST_PRESENT
launcher_stage='EVIDENCE_BASELINE'; exact_root "$CONTROL" && exact_root "$EVIDENCE" || fail ROOT_INVALID; schema "$CONTROL" "${CONTROL_NAMES[@]}" && schema "$EVIDENCE" "${EVIDENCE_NAMES[@]}" || fail SCHEMA_INVALID
for name in "${CONTROL_NAMES[@]}"; do exact_member "$CONTROL/$name" || fail MEMBER_INVALID; done; for name in "${EVIDENCE_NAMES[@]}"; do exact_member "$EVIDENCE/$name" || fail MEMBER_INVALID; done
baseline="$(snapshot)" || fail SNAPSHOT_FAILED
launcher_stage='COMPONENT_PREFLIGHT'; for item in "${COMPONENTS[@]}"; do IFS='|' read -r path size hash <<<"$item"; exact_script "$path" "$size" "$hash" || fail COMPONENT_MISMATCH; done
launcher_stage='DEST_CREATE'; set -C; exec 9>"$DEST" || fail CREATE_COLLISION; /usr/bin/cat -- "$SOURCE" >&9 || fail WRITE_FAILED; exec 9>&- || fail CLOSE_FAILED; set +C
launcher_stage='DEST_VALIDATE'; exact_script "$DEST" "$EXPECTED_SIZE" "$EXPECTED_SHA" || fail DEST_MISMATCH
launcher_stage='PREINVOKE_RECHECK'; exact_script "$SOURCE" "$EXPECTED_SIZE" "$EXPECTED_SHA" || fail SOURCE_DRIFT; [[ "$source_before" == "$(/usr/bin/stat -c '%F|%u|%a|%s|%Y|%Z' -- "$SOURCE")|$(sha "$SOURCE")" && "$baseline" == "$(snapshot)" ]] || fail BASELINE_DRIFT
for item in "${COMPONENTS[@]}"; do IFS='|' read -r path size hash <<<"$item"; exact_script "$path" "$size" "$hash" || fail COMPONENT_DRIFT; done
launcher_stage='CLASSIFIER_RUN'; set -C; exec 7>"$OUTPUT" || fail OUTPUT_COLLISION; exec 8>"$ERROR" || fail ERROR_COLLISION; set +C; trap - ERR; set +e; /usr/bin/timeout 30 /usr/bin/bash "$DEST" >&7 2>&8; classifier_exit=$?; set -e; trap on_err ERR; exec 7>&- || fail OUTPUT_CLOSE; exec 8>&- || fail ERROR_CLOSE
[[ -f "$OUTPUT" && ! -L "$OUTPUT" && "$(/usr/bin/realpath -e -- "$OUTPUT")" == "$OUTPUT" && "$(/usr/bin/stat -c %u:%a -- "$OUTPUT")" == "$(/usr/bin/id -u):600" && -f "$ERROR" && ! -L "$ERROR" && "$(/usr/bin/realpath -e -- "$ERROR")" == "$ERROR" && "$(/usr/bin/stat -c %u:%a -- "$ERROR")" == "$(/usr/bin/id -u):600" ]] || fail CAPTURE_UNSAFE
[[ "$(/usr/bin/stat -c %s -- "$OUTPUT")" -le 512 && ! -s "$ERROR" && "$(/usr/bin/wc -l <"$OUTPUT" | /usr/bin/tr -d '[:space:]')" == 1 && "$(LC_ALL=C /usr/bin/tr -cd '\r' <"$OUTPUT" | /usr/bin/wc -c | /usr/bin/tr -d '[:space:]')" == 0 ]] || fail CAPTURE_INVALID
capture_before="$(/usr/bin/stat -c '%F|%u|%a|%s|%Y|%Z' -- "$OUTPUT")|$(sha "$OUTPUT")|$(/usr/bin/stat -c '%F|%u|%a|%s|%Y|%Z' -- "$ERROR")|$(sha "$ERROR")" || fail CAPTURE_STAT
exec 6<"$OUTPUT" || fail OUTPUT_READ
IFS= read -r classifier_output <&6 || { exec 6<&-; fail CAPTURE_INVALID; }
classifier_trailing=''; if IFS= read -r classifier_trailing <&6 || [[ -n "$classifier_trailing" ]]; then exec 6<&-; fail CAPTURE_INVALID; fi
exec 6<&- || fail OUTPUT_CLOSE
valid_result "$classifier_output" "$classifier_exit" || fail RESULT_INVALID
launcher_stage='POSTCHECK'; exact_script "$SOURCE" "$EXPECTED_SIZE" "$EXPECTED_SHA" && exact_script "$DEST" "$EXPECTED_SIZE" "$EXPECTED_SHA" || fail SCRIPT_DRIFT
[[ "$source_before" == "$(/usr/bin/stat -c '%F|%u|%a|%s|%Y|%Z' -- "$SOURCE")|$(sha "$SOURCE")" && "$baseline" == "$(snapshot)" ]] || fail BASELINE_DRIFT
[[ "$capture_before" == "$(/usr/bin/stat -c '%F|%u|%a|%s|%Y|%Z' -- "$OUTPUT")|$(sha "$OUTPUT")|$(/usr/bin/stat -c '%F|%u|%a|%s|%Y|%Z' -- "$ERROR")|$(sha "$ERROR")" ]] || fail CAPTURE_DRIFT
launcher_done=1; trap - ERR EXIT; printf 'P8_V5_FINAL_PASS|%s\n' "$classifier_output"
