#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null

readonly CONTROL='/home/jvpanettiere/.pal-p8-v5-orchestration-evidence-c7319af'
readonly EVIDENCE='/home/jvpanettiere/.pal-p8-inventory-evidence-v5-a5187de'
readonly PROTOCOL='/home/jvpanettiere/pal-p8-inventory-diagnostic-protocol-v5.sh'
readonly PARSER='/home/jvpanettiere/pal-p8-inventory-output-parser-upload.sh'
readonly SOURCE='/home/jvpanettiere/pal-p8-staging-readonly-inventory-v5.sh'
readonly WRAPPER='/home/jvpanettiere/pal-p8-inventory-durable-v5-wrapper-c7319af.sh'
readonly FULL='/home/jvpanettiere/pal-p8-inventory-durable-v5-readback-c7319af.sh'
readonly DIAG='/home/jvpanettiere/pal-p8-inventory-durable-v5-diagnostic-readback-c7319af.sh'

fixed(){ printf '%s\n' "$1"; exit "${2:-1}"; }
invalid(){
  case "$1:$2" in
    ARGUMENTS:NONZERO_ARGUMENTS|TOOLS:TOOL_MISSING|CONTROL_INVOKED:MARKER_FORMAT_OR_VALUE|CONTROL_STDERR:NONEMPTY|WRAPPER_RECORD:FORMAT_OR_PAIR|FULL_RECORD:FORMAT_OR_PAIR|DIAGNOSTIC_RECORD:FORMAT_OR_PAIR|EVIDENCE_STARTED:FORMAT_OR_VALUE|EVIDENCE_STATE:FORMAT_OR_VALUE|PROTOCOL:NONZERO_OR_OUTPUT_INVALID|PARSER:NONZERO_OR_OUTPUT_INVALID|CONSISTENCY:CROSS_LAYER_MISMATCH) ;;
    *) fixed 'P8_V5_EVIDENCE_INVALID|STAGE_CONSISTENCY|REASON_CROSS_LAYER_MISMATCH' ;;
  esac
  fixed "P8_V5_EVIDENCE_INVALID|STAGE_$1|REASON_$2"
}
sha(){ sha256sum -- "$1" | cut -d' ' -f1; }
owned_root(){ [[ -d "$1" && ! -L "$1" && "$(realpath -e -- "$1")" == "$1" && "$(stat -c %u:%a -- "$1")" == "$(id -u):700" ]]; }
owned_file(){ [[ -f "$1" && ! -L "$1" && "$(realpath -e -- "$1")" == "$1" && "$(stat -c %u:%a -- "$1")" == "$(id -u):600" ]]; }
script_exact(){ owned_file "$1" && [[ "$(stat -c %s -- "$1")" == "$2" && "$(sha "$1")" == "$3" ]] && [[ "$(LC_ALL=C tr -cd '\r' <"$1" | wc -c | tr -d '[:space:]')" == 0 ]] && /usr/bin/bash -n "$1"; }
read_one_line(){ local target="$1" path="$2" cap="$3" value; [[ "$(stat -c %s -- "$path")" -le "$cap" ]] || return 2; value=$(<"$path"); [[ "$value" != *$'\n'* && "$value" != *$'\r'* ]] || return 3; printf -v "$target" '%s' "$value"; }
read_fixed(){ local target="$1" path="$2" cap="$3" invalid_stage="$4" invalid_reason="$5" rc; read_one_line "$target" "$path" "$cap" || { rc=$?; [[ $rc == 2 ]] && fixed P8_V5_EVIDENCE_CAPPED; invalid "$invalid_stage" "$invalid_reason"; }; }
exact_members(){ local stage="$1" root="$2"; shift 2; local -a actual expected=("$@"); shopt -s nullglob dotglob; actual=("$root"/*); shopt -u nullglob dotglob; [[ ${#actual[@]} -eq ${#expected[@]} ]] || fixed P8_V5_EVIDENCE_INCOMPLETE; local n found; for n in "${actual[@]}"; do found=0; for expected_name in "${expected[@]}"; do [[ "$n" == "$root/$expected_name" ]] && found=1; done; [[ $found == 1 ]] || invalid "$stage" FORMAT_OR_VALUE; done; }
valid_diagnostic(){ case "$1" in DIAGNOSTIC_V5_COMPLETE_SUCCESS|DIAGNOSTIC_V5_COMPLETE_FAIL_STARTUP|DIAGNOSTIC_V5_COMPLETE_FAIL_P7_SELF_TEST|DIAGNOSTIC_V5_COMPLETE_FAIL_SESSION|DIAGNOSTIC_V5_COMPLETE_FAIL_PROPOSED_SA|DIAGNOSTIC_V5_COMPLETE_FAIL_INFRASTRUCTURE|DIAGNOSTIC_V5_COMPLETE_FAIL_P8_COUNTS|DIAGNOSTIC_V5_COMPLETE_FAIL_P7_BINDING|DIAGNOSTIC_V5_COMPLETE_FAIL_P6_SCANNER_REVISION|DIAGNOSTIC_V5_COMPLETE_FAIL_P6_SCANNER_TRAFFIC|DIAGNOSTIC_V5_COMPLETE_FAIL_P6_SCHEDULER|DIAGNOSTIC_V5_COMPLETE_FAIL_P6_EVENTARC|DIAGNOSTIC_V5_COMPLETE_FAIL_API_CHECKS|DIAGNOSTIC_V5_COMPLETE_FAIL_IAM_COUNTS|DIAGNOSTIC_V5_COMPLETE_FAIL_MANIFEST|DIAGNOSTIC_V5_COMPLETE_FAIL_FINAL_OUTPUT|DIAGNOSTIC_V5_CLEANUP_FAILED|DIAGNOSTIC_V5_INCOMPLETE|DIAGNOSTIC_V5_EMPTY|DIAGNOSTIC_V5_INVALID|DIAGNOSTIC_V5_CAPPED|NOT_STARTED|INCOMPLETE) return 0;; *) return 1;; esac; }

[[ $# == 0 ]] || invalid ARGUMENTS NONZERO_ARGUMENTS
for tool in bash sha256sum stat realpath id cut tr wc head; do command -v -- "$tool" >/dev/null 2>&1 || invalid TOOLS TOOL_MISSING; done

script_exact "$PROTOCOL" 4476 d35310b59cb1ac2cd618dfba6335588fb7450ed3293e96ba4f968e4e4bcf05d6 || fixed P8_V5_EVIDENCE_MISMATCH
script_exact "$PARSER" 3561 609e74dc5551d3777fd9c09a95c05f55c996b71600ca0f01baa88ed76e0321f0 || fixed P8_V5_EVIDENCE_MISMATCH
script_exact "$SOURCE" 44069 9969103e2c9dda18a854cffb210f36e064db918dc0f8753c843cb13511ae61cd || fixed P8_V5_EVIDENCE_MISMATCH
script_exact "$WRAPPER" 11259 b1977d5297a75f73641f73585492b12147455d85a706a7da67cb9a0c0539508a || fixed P8_V5_EVIDENCE_MISMATCH
script_exact "$FULL" 1917 1cbe86df7dec9d98224e6fdb029df9fc5e2ef8bc26e7381204725ca341676fdd || fixed P8_V5_EVIDENCE_MISMATCH
script_exact "$DIAG" 2384 333ea15734d72d4f360da5a7d6ca1adc750c74ea72cd031996773696a818746f || fixed P8_V5_EVIDENCE_MISMATCH

owned_root "$CONTROL" && owned_root "$EVIDENCE" || fixed P8_V5_EVIDENCE_INCOMPLETE
exact_members EVIDENCE_STATE "$CONTROL" wrapper.invoked wrapper.stdout wrapper.stderr wrapper.exit full.invoked full.stdout full.stderr full.exit diagnostic.invoked diagnostic.stdout diagnostic.stderr diagnostic.exit
exact_members EVIDENCE_STATE "$EVIDENCE" STARTED stage stdout stderr diagnostic.raw diagnostic result cleanup
for name in wrapper.invoked wrapper.stdout wrapper.stderr wrapper.exit full.invoked full.stdout full.stderr full.exit diagnostic.invoked diagnostic.stdout diagnostic.stderr diagnostic.exit; do owned_file "$CONTROL/$name" || fixed P8_V5_EVIDENCE_INCOMPLETE; done
for name in STARTED stage stdout stderr diagnostic.raw diagnostic result cleanup; do owned_file "$EVIDENCE/$name" || fixed P8_V5_EVIDENCE_INCOMPLETE; done

read_fixed wrapper_invoked "$CONTROL/wrapper.invoked" 16 CONTROL_INVOKED MARKER_FORMAT_OR_VALUE; read_fixed full_invoked "$CONTROL/full.invoked" 16 CONTROL_INVOKED MARKER_FORMAT_OR_VALUE; read_fixed diagnostic_invoked "$CONTROL/diagnostic.invoked" 16 CONTROL_INVOKED MARKER_FORMAT_OR_VALUE
[[ "$wrapper_invoked" == WRAPPER && "$full_invoked" == FULL && "$diagnostic_invoked" == DIAGNOSTIC ]] || invalid CONTROL_INVOKED MARKER_FORMAT_OR_VALUE
[[ ! -s "$CONTROL/wrapper.stderr" && ! -s "$CONTROL/full.stderr" && ! -s "$CONTROL/diagnostic.stderr" ]] || invalid CONTROL_STDERR NONEMPTY
read_fixed wrapper "$CONTROL/wrapper.stdout" 64 WRAPPER_RECORD FORMAT_OR_PAIR; read_fixed wrapper_exit "$CONTROL/wrapper.exit" 4 WRAPPER_RECORD FORMAT_OR_PAIR
[[ "$(stat -c %s -- "$CONTROL/full.stdout")" -le 70000 ]] || fixed P8_V5_EVIDENCE_CAPPED
full_first=$(/usr/bin/head -n 1 -- "$CONTROL/full.stdout")
read_fixed full_exit "$CONTROL/full.exit" 4 FULL_RECORD FORMAT_OR_PAIR; read_fixed diagnostic "$CONTROL/diagnostic.stdout" 128 DIAGNOSTIC_RECORD FORMAT_OR_PAIR; read_fixed diagnostic_exit "$CONTROL/diagnostic.exit" 4 DIAGNOSTIC_RECORD FORMAT_OR_PAIR

case "$wrapper:$wrapper_exit" in P8_INVENTORY_V5_PASS:0|P8_INVENTORY_V5_FAIL:1|'':124|'':129|'':130|'':137|'':143|P8_INVENTORY_V5_FAIL:124|P8_INVENTORY_V5_FAIL:129|P8_INVENTORY_V5_FAIL:130|P8_INVENTORY_V5_FAIL:137|P8_INVENTORY_V5_FAIL:143) ;; *) invalid WRAPPER_RECORD FORMAT_OR_PAIR;; esac
case "$full_first:$full_exit" in PASS:0|FAIL:1|INCOMPLETE:1|NOT_STARTED:0) ;; *) invalid FULL_RECORD FORMAT_OR_PAIR;; esac
valid_diagnostic "$diagnostic" && [[ "$diagnostic_exit" == 0 || "$diagnostic:$diagnostic_exit" == INCOMPLETE:1 ]] || invalid DIAGNOSTIC_RECORD FORMAT_OR_PAIR

read_fixed started "$EVIDENCE/STARTED" 16 EVIDENCE_STARTED FORMAT_OR_VALUE; [[ "$started" == STARTED ]] || invalid EVIDENCE_STARTED FORMAT_OR_VALUE
read_fixed stage "$EVIDENCE/stage" 16 EVIDENCE_STATE FORMAT_OR_VALUE; read_fixed result "$EVIDENCE/result" 32 EVIDENCE_STATE FORMAT_OR_VALUE; read_fixed cleanup "$EVIDENCE/cleanup" 48 EVIDENCE_STATE FORMAT_OR_VALUE; read_fixed stored "$EVIDENCE/diagnostic" 128 DIAGNOSTIC_RECORD FORMAT_OR_PAIR
[[ "$stage" == COMPLETE && "$result" =~ ^P8_INVENTORY_V5_(PASS|FAIL)$ && "$cleanup" == INVENTORY_EVIDENCE_CLEANUP_PASS ]] || invalid EVIDENCE_STATE FORMAT_OR_VALUE
valid_diagnostic "$stored" || invalid DIAGNOSTIC_RECORD FORMAT_OR_PAIR
[[ "$(stat -c %s -- "$EVIDENCE/stdout")" -le 65536 && "$(stat -c %s -- "$EVIDENCE/stderr")" -le 65536 && "$(stat -c %s -- "$EVIDENCE/diagnostic.raw")" -le 8192 ]] || fixed P8_V5_EVIDENCE_CAPPED
set +e
recomputed=$(/usr/bin/bash "$PROTOCOL" "$EVIDENCE/diagnostic.raw")
protocol_exit=$?
set -e
[[ "$protocol_exit" == 0 ]] || invalid PROTOCOL NONZERO_OR_OUTPUT_INVALID
valid_diagnostic "$recomputed" || invalid PROTOCOL NONZERO_OR_OUTPUT_INVALID
[[ "$stored" == "$recomputed" && "$diagnostic" == "$recomputed" ]] || fixed P8_V5_EVIDENCE_MISMATCH
set +e
parser=$(/usr/bin/bash "$PARSER" "$EVIDENCE/stdout")
parser_exit=$?
set -e
case "$parser:$parser_exit" in
  P8_INVENTORY_PARSE_PASS:0|P8_INVENTORY_PARSE_FAIL:1) ;;
  *) invalid PARSER NONZERO_OR_OUTPUT_INVALID ;;
esac

case "$wrapper" in '') wrapper_class=EMPTY;; P8_INVENTORY_V5_PASS) wrapper_class=PASS;; P8_INVENTORY_V5_FAIL) wrapper_class=FAIL;; esac
if [[ "$result" == P8_INVENTORY_V5_PASS ]]; then
  [[ "$wrapper:$wrapper_exit:$full_first:$full_exit:$diagnostic:$diagnostic_exit:$parser:$parser_exit" == 'P8_INVENTORY_V5_PASS:0:PASS:0:DIAGNOSTIC_V5_COMPLETE_SUCCESS:0:P8_INVENTORY_PARSE_PASS:0' ]] || invalid CONSISTENCY CROSS_LAYER_MISMATCH
else
  [[ "$wrapper:$wrapper_exit:$full_first:$full_exit:$parser:$parser_exit" == 'P8_INVENTORY_V5_FAIL:1:FAIL:1:P8_INVENTORY_PARSE_FAIL:1' ]] || invalid CONSISTENCY CROSS_LAYER_MISMATCH
  case "$diagnostic:$diagnostic_exit" in
    DIAGNOSTIC_V5_COMPLETE_FAIL_STARTUP:0|DIAGNOSTIC_V5_COMPLETE_FAIL_P7_SELF_TEST:0|DIAGNOSTIC_V5_COMPLETE_FAIL_SESSION:0|DIAGNOSTIC_V5_COMPLETE_FAIL_PROPOSED_SA:0|DIAGNOSTIC_V5_COMPLETE_FAIL_INFRASTRUCTURE:0|DIAGNOSTIC_V5_COMPLETE_FAIL_P8_COUNTS:0|DIAGNOSTIC_V5_COMPLETE_FAIL_P7_BINDING:0|DIAGNOSTIC_V5_COMPLETE_FAIL_P6_SCANNER_REVISION:0|DIAGNOSTIC_V5_COMPLETE_FAIL_P6_SCANNER_TRAFFIC:0|DIAGNOSTIC_V5_COMPLETE_FAIL_P6_SCHEDULER:0|DIAGNOSTIC_V5_COMPLETE_FAIL_P6_EVENTARC:0|DIAGNOSTIC_V5_COMPLETE_FAIL_API_CHECKS:0|DIAGNOSTIC_V5_COMPLETE_FAIL_IAM_COUNTS:0|DIAGNOSTIC_V5_COMPLETE_FAIL_MANIFEST:0|DIAGNOSTIC_V5_COMPLETE_FAIL_FINAL_OUTPUT:0|DIAGNOSTIC_V5_CLEANUP_FAILED:0|DIAGNOSTIC_V5_INCOMPLETE:0|DIAGNOSTIC_V5_EMPTY:0|DIAGNOSTIC_V5_INVALID:0|DIAGNOSTIC_V5_CAPPED:0) ;;
    *) invalid CONSISTENCY CROSS_LAYER_MISMATCH ;;
  esac
fi
fixed "P8_V5_EVIDENCE_CLASS|WRAPPER_${wrapper_class}_${wrapper_exit}|FULL_${full_first}_${full_exit}|${diagnostic}_${diagnostic_exit}|PARSER_${parser#P8_INVENTORY_PARSE_}|CONSISTENT" 0
