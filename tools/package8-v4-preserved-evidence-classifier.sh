#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null

readonly CONTROL='/home/jvpanettiere/.pal-p8-v4-orchestration-evidence-db63225'
readonly EVIDENCE='/home/jvpanettiere/.pal-p8-inventory-evidence-v4-96356ac'
readonly PROTOCOL='/home/jvpanettiere/pal-p8-inventory-diagnostic-protocol-v4.sh'
readonly PARSER='/home/jvpanettiere/pal-p8-inventory-output-parser-upload.sh'
readonly SOURCE='/home/jvpanettiere/pal-p8-staging-readonly-inventory-v4.sh'
readonly WRAPPER='/home/jvpanettiere/pal-p8-inventory-durable-v4-wrapper-db63225.sh'
readonly FULL='/home/jvpanettiere/pal-p8-inventory-durable-v4-readback-db63225.sh'
readonly DIAG='/home/jvpanettiere/pal-p8-inventory-durable-v4-diagnostic-readback-db63225.sh'

fixed(){ printf '%s\n' "$1"; exit "${2:-1}"; }
sha(){ sha256sum -- "$1" | cut -d' ' -f1; }
owned_root(){ [[ -d "$1" && ! -L "$1" && "$(realpath -e -- "$1")" == "$1" && "$(stat -c %u:%a -- "$1")" == "$(id -u):700" ]]; }
owned_file(){ [[ -f "$1" && ! -L "$1" && "$(realpath -e -- "$1")" == "$1" && "$(stat -c %u:%a -- "$1")" == "$(id -u):600" ]]; }
script_exact(){ owned_file "$1" && [[ "$(stat -c %s -- "$1")" == "$2" && "$(sha "$1")" == "$3" ]] && [[ "$(LC_ALL=C tr -cd '\r' <"$1" | wc -c | tr -d '[:space:]')" == 0 ]] && /usr/bin/bash -n "$1"; }
read_one_line(){ local target="$1" path="$2" cap="$3" value; [[ "$(stat -c %s -- "$path")" -le "$cap" ]] || return 2; value=$(<"$path"); [[ "$value" != *$'\n'* && "$value" != *$'\r'* ]] || return 3; printf -v "$target" '%s' "$value"; }
read_fixed(){ local rc; read_one_line "$@" || { rc=$?; [[ $rc == 2 ]] && fixed P8_V4_EVIDENCE_CAPPED; fixed P8_V4_EVIDENCE_INVALID; }; }
exact_members(){ local root="$1"; shift; local -a actual expected=("$@"); shopt -s nullglob dotglob; actual=("$root"/*); shopt -u nullglob dotglob; [[ ${#actual[@]} -eq ${#expected[@]} ]] || fixed P8_V4_EVIDENCE_INCOMPLETE; local n found; for n in "${actual[@]}"; do found=0; for expected_name in "${expected[@]}"; do [[ "$n" == "$root/$expected_name" ]] && found=1; done; [[ $found == 1 ]] || fixed P8_V4_EVIDENCE_INVALID; done; }

[[ $# == 0 ]] || fixed P8_V4_EVIDENCE_INVALID
for tool in bash sha256sum stat realpath id cut tr wc head; do command -v -- "$tool" >/dev/null 2>&1 || fixed P8_V4_EVIDENCE_INCOMPLETE; done

script_exact "$PROTOCOL" 4476 15795b93086401848e535f3bd52a9eef5b1fd6b622b6390b5538d2f521a3f648 || fixed P8_V4_EVIDENCE_MISMATCH
script_exact "$PARSER" 3561 609e74dc5551d3777fd9c09a95c05f55c996b71600ca0f01baa88ed76e0321f0 || fixed P8_V4_EVIDENCE_MISMATCH
script_exact "$SOURCE" 40876 5feb5644b3551023e4d98933b0641e887d411f5f4fb376207d4d1bfdd71520cc || fixed P8_V4_EVIDENCE_MISMATCH
script_exact "$WRAPPER" 11259 b4801334eb66786193cf3119624fc5eff4997989cb2a0297132e06f7ac690b05 || fixed P8_V4_EVIDENCE_MISMATCH
script_exact "$FULL" 1917 7bc1bce089c5b5b2cb4abc2b367ac60964092b8af32435dee0384dcbedcdffa5 || fixed P8_V4_EVIDENCE_MISMATCH
script_exact "$DIAG" 2384 8167bd218a8c6d9d7067ccdcadedff9ea2085a88a3a47a1cb323fda90bacbc7f || fixed P8_V4_EVIDENCE_MISMATCH

owned_root "$CONTROL" && owned_root "$EVIDENCE" || fixed P8_V4_EVIDENCE_INCOMPLETE
exact_members "$CONTROL" wrapper.invoked wrapper.stdout wrapper.stderr wrapper.exit full.invoked full.stdout full.stderr full.exit diagnostic.invoked diagnostic.stdout diagnostic.stderr diagnostic.exit
exact_members "$EVIDENCE" STARTED stage stdout stderr diagnostic.raw diagnostic result cleanup
for name in wrapper.invoked wrapper.stdout wrapper.stderr wrapper.exit full.invoked full.stdout full.stderr full.exit diagnostic.invoked diagnostic.stdout diagnostic.stderr diagnostic.exit; do owned_file "$CONTROL/$name" || fixed P8_V4_EVIDENCE_INCOMPLETE; done
for name in STARTED stage stdout stderr diagnostic.raw diagnostic result cleanup; do owned_file "$EVIDENCE/$name" || fixed P8_V4_EVIDENCE_INCOMPLETE; done

read_fixed wrapper_invoked "$CONTROL/wrapper.invoked" 16; read_fixed full_invoked "$CONTROL/full.invoked" 16; read_fixed diagnostic_invoked "$CONTROL/diagnostic.invoked" 16
[[ "$wrapper_invoked" == WRAPPER && "$full_invoked" == FULL && "$diagnostic_invoked" == DIAGNOSTIC ]] || fixed P8_V4_EVIDENCE_INVALID
[[ ! -s "$CONTROL/wrapper.stderr" && ! -s "$CONTROL/full.stderr" && ! -s "$CONTROL/diagnostic.stderr" ]] || fixed P8_V4_EVIDENCE_INVALID
read_fixed wrapper "$CONTROL/wrapper.stdout" 64; read_fixed wrapper_exit "$CONTROL/wrapper.exit" 4
full_first=$(/usr/bin/head -n 1 -- "$CONTROL/full.stdout"); [[ "$(stat -c %s -- "$CONTROL/full.stdout")" -le 70000 ]] || fixed P8_V4_EVIDENCE_CAPPED
read_fixed full_exit "$CONTROL/full.exit" 4; read_fixed diagnostic "$CONTROL/diagnostic.stdout" 128; read_fixed diagnostic_exit "$CONTROL/diagnostic.exit" 4

case "$wrapper:$wrapper_exit" in P8_INVENTORY_V4_PASS:0|P8_INVENTORY_V4_FAIL:1|'':124|'':129|'':130|'':137|'':143|P8_INVENTORY_V4_FAIL:124|P8_INVENTORY_V4_FAIL:129|P8_INVENTORY_V4_FAIL:130|P8_INVENTORY_V4_FAIL:137|P8_INVENTORY_V4_FAIL:143) ;; *) fixed P8_V4_EVIDENCE_INVALID;; esac
case "$full_first:$full_exit" in PASS:0|FAIL:1|INCOMPLETE:1|NOT_STARTED:0) ;; *) fixed P8_V4_EVIDENCE_INVALID;; esac
case "$diagnostic:$diagnostic_exit" in DIAGNOSTIC_V4_COMPLETE_SUCCESS:0|DIAGNOSTIC_V4_COMPLETE_FAIL_STARTUP:0|DIAGNOSTIC_V4_COMPLETE_FAIL_P7_SELF_TEST:0|DIAGNOSTIC_V4_COMPLETE_FAIL_SESSION:0|DIAGNOSTIC_V4_COMPLETE_FAIL_PROPOSED_SA:0|DIAGNOSTIC_V4_COMPLETE_FAIL_INFRASTRUCTURE:0|DIAGNOSTIC_V4_COMPLETE_FAIL_P8_COUNTS:0|DIAGNOSTIC_V4_COMPLETE_FAIL_P7_BINDING:0|DIAGNOSTIC_V4_COMPLETE_FAIL_P6_SCANNER_REVISION:0|DIAGNOSTIC_V4_COMPLETE_FAIL_P6_SCANNER_TRAFFIC:0|DIAGNOSTIC_V4_COMPLETE_FAIL_P6_SCHEDULER:0|DIAGNOSTIC_V4_COMPLETE_FAIL_P6_EVENTARC:0|DIAGNOSTIC_V4_COMPLETE_FAIL_API_CHECKS:0|DIAGNOSTIC_V4_COMPLETE_FAIL_IAM_COUNTS:0|DIAGNOSTIC_V4_COMPLETE_FAIL_MANIFEST:0|DIAGNOSTIC_V4_COMPLETE_FAIL_FINAL_OUTPUT:0|DIAGNOSTIC_V4_CLEANUP_FAILED:0|DIAGNOSTIC_V4_INCOMPLETE:0|DIAGNOSTIC_V4_EMPTY:0|DIAGNOSTIC_V4_INVALID:0|DIAGNOSTIC_V4_CAPPED:0|NOT_STARTED:0|INCOMPLETE:1) ;; *) fixed P8_V4_EVIDENCE_INVALID;; esac

read_fixed started "$EVIDENCE/STARTED" 16; [[ "$started" == STARTED ]] || fixed P8_V4_EVIDENCE_INVALID
read_fixed stage "$EVIDENCE/stage" 16; read_fixed result "$EVIDENCE/result" 32; read_fixed cleanup "$EVIDENCE/cleanup" 48; read_fixed stored "$EVIDENCE/diagnostic" 128
[[ "$stage" == COMPLETE && "$result" =~ ^P8_INVENTORY_V4_(PASS|FAIL)$ && "$cleanup" == INVENTORY_EVIDENCE_CLEANUP_PASS ]] || fixed P8_V4_EVIDENCE_INCOMPLETE
[[ "$(stat -c %s -- "$EVIDENCE/stdout")" -le 65536 && "$(stat -c %s -- "$EVIDENCE/stderr")" -le 65536 && "$(stat -c %s -- "$EVIDENCE/diagnostic.raw")" -le 8192 ]] || fixed P8_V4_EVIDENCE_CAPPED
recomputed=$(/usr/bin/bash "$PROTOCOL" "$EVIDENCE/diagnostic.raw") || fixed P8_V4_EVIDENCE_INVALID
[[ "$stored" == "$recomputed" && "$diagnostic" == "$recomputed" ]] || fixed P8_V4_EVIDENCE_MISMATCH
parser=$(/usr/bin/bash "$PARSER" "$EVIDENCE/stdout") || true
case "$parser" in P8_INVENTORY_PARSE_PASS|P8_INVENTORY_PARSE_FAIL) ;; *) fixed P8_V4_EVIDENCE_INVALID;; esac

case "$wrapper" in '') wrapper_class=EMPTY;; P8_INVENTORY_V4_PASS) wrapper_class=PASS;; P8_INVENTORY_V4_FAIL) wrapper_class=FAIL;; esac
fixed "P8_V4_EVIDENCE_CLASS|WRAPPER_${wrapper_class}_${wrapper_exit}|FULL_${full_first}_${full_exit}|${diagnostic}_${diagnostic_exit}|PARSER_${parser#P8_INVENTORY_PARSE_}|CONSISTENT" 0
