#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null

readonly ACCOUNT='jvpanettiere@gmail.com'
readonly PROJECT='pal-safety-hub-staging'
readonly DIAG_ARCHIVE='/tmp/pal-p8-v2-diagnostic-readback-d9990ab.tgz'
readonly DIAG_ARCHIVE_SIZE=1724
readonly DIAG_ARCHIVE_SHA='cd23f3141e2e8d662b3417b4c760267271de1c3c91e393dc13470dae82cd342e'
readonly DIAG_VERIFY='/tmp/pal-p8-v2-diagnostic-readback-verify-d9990ab'
readonly EXEC_ARCHIVE='/tmp/pal-p8-v2-inventory-execution-ab9f96f.tgz'
readonly EXEC_ARCHIVE_SIZE=12618
readonly EXEC_ARCHIVE_SHA='42938fb9eae930395b353dc8ed6ec95bccd73b9e808dd8b5b9e2ca4d1abeebf8'
readonly EXEC_VERIFY='/tmp/pal-p8-v2-inventory-execution-verify-ab9f96f'
readonly CONTROL='/home/jvpanettiere/.pal-p8-v2-orchestration-evidence-b348e11'
readonly EVIDENCE='/home/jvpanettiere/.pal-p8-inventory-evidence-v2-6893b6a'
readonly PROTOCOL='/home/jvpanettiere/pal-p8-inventory-diagnostic-protocol-v2.sh'
readonly PARSER='/home/jvpanettiere/pal-p8-inventory-output-parser-upload.sh'
readonly SOURCE='/home/jvpanettiere/pal-p8-staging-readonly-inventory-v2.sh'
readonly WRAPPER='/home/jvpanettiere/pal-p8-inventory-durable-v2-wrapper-ab9f96f.sh'
readonly FULL='/home/jvpanettiere/pal-p8-inventory-durable-v2-readback-ab9f96f.sh'
readonly DIAG='/home/jvpanettiere/pal-p8-inventory-durable-v2-diagnostic-readback-d9990ab.sh'

emit(){ printf '%s\n' "$1"; }
fail(){ emit "P8_V2_ORCHESTRATOR_FAIL_${1}"; exit 1; }
sha(){ sha256sum -- "$1" | cut -d' ' -f1; }
owned_file(){ [[ -f "$1" && ! -L "$1" && "$(realpath -e -- "$1")" == "$1" && "$(stat -c %u:%a -- "$1")" == "$(id -u):600" ]]; }
owned_regular(){ [[ -f "$1" && ! -L "$1" && "$(realpath -e -- "$1")" == "$1" && "$(stat -c %u -- "$1")" == "$(id -u)" ]]; }
valid_file(){ owned_file "$1" && [[ "$(stat -c %s -- "$1")" == "$2" && "$(sha "$1")" == "$3" ]] && [[ "$(LC_ALL=C tr -cd '\r' <"$1" | wc -c | tr -d '[:space:]')" == 0 ]] && /usr/bin/bash -n "$1"; }
normalize_extracted(){ local path="$1" size="$2" digest="$3" label="$4"; owned_regular "$path" || fail "${label}_EXTRACTED"; chmod 600 -- "$path" || fail "${label}_MODE"; valid_file "$path" "$size" "$digest" || fail "${label}_EXTRACTED"; }
write_once(){ local path="$1" value="$2"; [[ ! -e "$path" && ! -L "$path" ]] || return 1; (set -o noclobber; printf '%s\n' "$value" >"$path") && chmod 600 -- "$path"; }
install_exact(){ local source="$1" target="$2" size="$3" digest="$4" label="$5"; valid_file "$source" "$size" "$digest" || fail "${label}_SOURCE"; if [[ -e "$target" || -L "$target" ]]; then valid_file "$target" "$size" "$digest" || fail "${label}_CONFLICT"; emit "INSTALL_IDENTICAL_${label}"; else install -m 600 -- "$source" "$target" || fail "${label}_INSTALL"; valid_file "$target" "$size" "$digest" || fail "${label}_VERIFY"; emit "INSTALL_CREATED_${label}"; fi; }
archive_exact(){ local archive="$1" size="$2" digest="$3" root="$4" list="$5" label="$6"; owned_file "$archive" || fail "${label}_ARCHIVE"; [[ "$(stat -c %s -- "$archive")" == "$size" && "$(sha "$archive")" == "$digest" ]] || fail "${label}_ARCHIVE"; [[ ! -e "$root" && ! -L "$root" ]] || fail "${label}_ROOT_EXISTS"; local actual; actual=$(tar -tzf "$archive") || fail "${label}_LIST"; [[ "$actual" == "$list" ]] || fail "${label}_MEMBERS"; mkdir -m 700 -- "$root" || fail "${label}_MKDIR"; tar --extract --gzip --file "$archive" --directory "$root" --no-same-owner --no-same-permissions || fail "${label}_EXTRACT"; [[ -d "$root" && ! -L "$root" && "$(realpath -e -- "$root")" == "$root" && "$(stat -c %u:%a -- "$root")" == "$(id -u):700" ]] || fail "${label}_ROOT"; }

readonly -a TOOLS=(bash gcloud jq sha256sum stat realpath timeout setsid mkfifo head truncate id cut tr wc chmod mv rm mkdir seq sleep kill env cat tar gzip install cmp find sort printf)
for tool in "${TOOLS[@]}"; do command -v -- "$tool" >/dev/null 2>&1 || fail TOOL; done

[[ ! -e "$CONTROL" && ! -L "$CONTROL" ]] || fail CONTROL_EXISTS
[[ ! -e "$EVIDENCE" && ! -L "$EVIDENCE" ]] || fail EVIDENCE_EXISTS
[[ "$(gcloud auth list --filter='status:ACTIVE' --format='value(account)')" == "$ACCOUNT" ]] || fail ACCOUNT
[[ "$(gcloud config get-value project)" == "$PROJECT" ]] || fail PROJECT

diag_members=$'tools/package8-inventory-diagnostic-protocol.sh\ntools/package8-inventory-durable-v2-diagnostic-readback.sh'
exec_members=$'tools/package8-inventory-diagnostic-protocol.sh\ntools/package8-inventory-output-parser.sh\ntools/package8-inventory-durable-v2-wrapper.sh\ntools/package8-inventory-durable-v2-readback.sh\ntools/package8-staging-readonly-inventory-v2.sh'
archive_exact "$DIAG_ARCHIVE" "$DIAG_ARCHIVE_SIZE" "$DIAG_ARCHIVE_SHA" "$DIAG_VERIFY" "$diag_members" DIAG
archive_exact "$EXEC_ARCHIVE" "$EXEC_ARCHIVE_SIZE" "$EXEC_ARCHIVE_SHA" "$EXEC_VERIFY" "$exec_members" EXEC

normalize_extracted "$DIAG_VERIFY/tools/package8-inventory-diagnostic-protocol.sh" 4429 3bdf076bd828f9c9c313f470a8725e89e4fe90ed918f9a601bcf73618d0f07b0 DIAG_PROTOCOL
normalize_extracted "$DIAG_VERIFY/tools/package8-inventory-durable-v2-diagnostic-readback.sh" 2115 a58d035c40b683560cd3007f74f2f41ff78da7d6c0aef4722990eef62a0465c7 DIAGNOSTIC
normalize_extracted "$EXEC_VERIFY/tools/package8-inventory-diagnostic-protocol.sh" 4429 3bdf076bd828f9c9c313f470a8725e89e4fe90ed918f9a601bcf73618d0f07b0 EXEC_PROTOCOL
normalize_extracted "$EXEC_VERIFY/tools/package8-inventory-output-parser.sh" 3561 609e74dc5551d3777fd9c09a95c05f55c996b71600ca0f01baa88ed76e0321f0 PARSER
normalize_extracted "$EXEC_VERIFY/tools/package8-inventory-durable-v2-wrapper.sh" 10917 e85619c7346ffaebcecd94aa7a1cae986f3c852d08da8e7bb980b0351faa851d WRAPPER
normalize_extracted "$EXEC_VERIFY/tools/package8-inventory-durable-v2-readback.sh" 1914 3db93bd6f7cdd826fdd0ebea890f5f55db983064d25411809cb6731be1403bb0 FULL
normalize_extracted "$EXEC_VERIFY/tools/package8-staging-readonly-inventory-v2.sh" 39965 b9c3bd537e4e0f91e67e0d9ee7e111205a08f5b6a7718e0bc3680999b908de47 SOURCE
cmp -s -- "$DIAG_VERIFY/tools/package8-inventory-diagnostic-protocol.sh" "$EXEC_VERIFY/tools/package8-inventory-diagnostic-protocol.sh" || fail PROTOCOL_MISMATCH

install_exact "$DIAG_VERIFY/tools/package8-inventory-diagnostic-protocol.sh" "$PROTOCOL" 4429 3bdf076bd828f9c9c313f470a8725e89e4fe90ed918f9a601bcf73618d0f07b0 PROTOCOL
install_exact "$EXEC_VERIFY/tools/package8-inventory-output-parser.sh" "$PARSER" 3561 609e74dc5551d3777fd9c09a95c05f55c996b71600ca0f01baa88ed76e0321f0 PARSER
install_exact "$EXEC_VERIFY/tools/package8-staging-readonly-inventory-v2.sh" "$SOURCE" 39965 b9c3bd537e4e0f91e67e0d9ee7e111205a08f5b6a7718e0bc3680999b908de47 SOURCE
install_exact "$EXEC_VERIFY/tools/package8-inventory-durable-v2-wrapper.sh" "$WRAPPER" 10917 e85619c7346ffaebcecd94aa7a1cae986f3c852d08da8e7bb980b0351faa851d WRAPPER
install_exact "$EXEC_VERIFY/tools/package8-inventory-durable-v2-readback.sh" "$FULL" 1914 3db93bd6f7cdd826fdd0ebea890f5f55db983064d25411809cb6731be1403bb0 FULL
install_exact "$DIAG_VERIFY/tools/package8-inventory-durable-v2-diagnostic-readback.sh" "$DIAG" 2115 a58d035c40b683560cd3007f74f2f41ff78da7d6c0aef4722990eef62a0465c7 DIAGNOSTIC

[[ ! -e "$EVIDENCE" && ! -L "$EVIDENCE" ]] || fail EVIDENCE_EXISTS
mkdir -m 700 -- "$CONTROL" || fail CONTROL_CREATE
[[ "$(realpath -e -- "$CONTROL")" == "$CONTROL" && "$(stat -c %u:%a -- "$CONTROL")" == "$(id -u):700" ]] || fail CONTROL_CREATE

write_once "$CONTROL/wrapper.invoked" WRAPPER || fail CONTROL_WRITE
wrapper_rc=0; timeout --signal=TERM --kill-after=15s 330s /usr/bin/bash "$WRAPPER" >"$CONTROL/wrapper.stdout" 2>"$CONTROL/wrapper.stderr" || wrapper_rc=$?
chmod 600 "$CONTROL/wrapper.stdout" "$CONTROL/wrapper.stderr"; wrapper_valid=1
[[ $(stat -c %s "$CONTROL/wrapper.stdout") -le 64 && ! -s "$CONTROL/wrapper.stderr" ]] || wrapper_valid=0
wrapper_value=$(<"$CONTROL/wrapper.stdout"); case "$wrapper_value:$wrapper_rc" in P8_INVENTORY_V2_PASS:0|P8_INVENTORY_V2_FAIL:1|'':124|'':129|'':130|'':137|'':143|P8_INVENTORY_V2_FAIL:124|P8_INVENTORY_V2_FAIL:129|P8_INVENTORY_V2_FAIL:130|P8_INVENTORY_V2_FAIL:137|P8_INVENTORY_V2_FAIL:143) ;; *) wrapper_valid=0;; esac
write_once "$CONTROL/wrapper.exit" "$wrapper_rc" || fail CONTROL_WRITE

write_once "$CONTROL/full.invoked" FULL || fail CONTROL_WRITE
full_rc=0; timeout 30s /usr/bin/bash "$FULL" >"$CONTROL/full.stdout" 2>"$CONTROL/full.stderr" || full_rc=$?
chmod 600 "$CONTROL/full.stdout" "$CONTROL/full.stderr"; full_valid=1
[[ $(stat -c %s "$CONTROL/full.stdout") -le 70000 && ! -s "$CONTROL/full.stderr" ]] || full_valid=0
full_first=$(head -n 1 "$CONTROL/full.stdout"); case "$full_first:$full_rc" in PASS:0|FAIL:1|INCOMPLETE:1|NOT_STARTED:0) ;; *) full_valid=0;; esac
write_once "$CONTROL/full.exit" "$full_rc" || fail CONTROL_WRITE

write_once "$CONTROL/diagnostic.invoked" DIAGNOSTIC || fail CONTROL_WRITE
diag_rc=0; timeout 30s /usr/bin/bash "$DIAG" >"$CONTROL/diagnostic.stdout" 2>"$CONTROL/diagnostic.stderr" || diag_rc=$?
chmod 600 "$CONTROL/diagnostic.stdout" "$CONTROL/diagnostic.stderr"; diag_valid=1
[[ $(stat -c %s "$CONTROL/diagnostic.stdout") -le 128 && ! -s "$CONTROL/diagnostic.stderr" ]] || diag_valid=0
diag_value=$(<"$CONTROL/diagnostic.stdout"); case "$diag_value:$diag_rc" in DIAGNOSTIC_COMPLETE_SUCCESS:0|DIAGNOSTIC_COMPLETE_FAIL_STARTUP:0|DIAGNOSTIC_COMPLETE_FAIL_P7_SELF_TEST:0|DIAGNOSTIC_COMPLETE_FAIL_SESSION:0|DIAGNOSTIC_COMPLETE_FAIL_PROPOSED_SA:0|DIAGNOSTIC_COMPLETE_FAIL_INFRASTRUCTURE:0|DIAGNOSTIC_COMPLETE_FAIL_PROCESSING:0|DIAGNOSTIC_COMPLETE_FAIL_FINAL_OUTPUT:0|DIAGNOSTIC_CLEANUP_FAILED:0|DIAGNOSTIC_PARTIAL_BEFORE_P7:0|DIAGNOSTIC_PARTIAL_AFTER_P7:0|DIAGNOSTIC_PARTIAL_AFTER_SESSION:0|DIAGNOSTIC_PARTIAL_AFTER_PROPOSED_SA:0|DIAGNOSTIC_EMPTY:0|DIAGNOSTIC_INVALID:0|DIAGNOSTIC_CAPPED:0|NOT_STARTED:0|INCOMPLETE:1) ;; *) diag_valid=0;; esac
write_once "$CONTROL/diagnostic.exit" "$diag_rc" || fail CONTROL_WRITE
emit P8_V2_ORCHESTRATION_PRESERVED
if [[ "$wrapper_valid" == 1 && "$full_valid" == 1 && "$diag_valid" == 1 && "$wrapper_rc" == 0 && "$full_first" == PASS && "$diag_value" == DIAGNOSTIC_COMPLETE_SUCCESS ]]; then emit P8_V2_ORCHESTRATION_PASS; exit 0; else emit P8_V2_ORCHESTRATION_FAIL; exit 1; fi
