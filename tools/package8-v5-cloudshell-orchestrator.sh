#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null

readonly ACCOUNT='jvpanettiere@gmail.com'
readonly PROJECT='pal-safety-hub-staging'
readonly DIAG_ARCHIVE='/tmp/pal-p8-v5-diagnostic-readback-c7319af.tgz'
readonly DIAG_ARCHIVE_SIZE=1670
readonly DIAG_ARCHIVE_SHA='ce85e3d2efcb3fbeec99c2db56a66f122ab1bdc9b8f5fdd3da99b222e3ca1b56'
readonly DIAG_VERIFY='/tmp/pal-p8-v5-diagnostic-readback-verify-c7319af'
readonly EXEC_ARCHIVE='/tmp/pal-p8-v5-inventory-execution-c7319af.tgz'
readonly EXEC_ARCHIVE_SIZE=12953
readonly EXEC_ARCHIVE_SHA='0d523283a54550043b382d97b855a8d8cc657ac69d8d4e857032da8a159ddb9b'
readonly EXEC_VERIFY='/tmp/pal-p8-v5-inventory-execution-verify-c7319af'
readonly CONTROL='/home/jvpanettiere/.pal-p8-v5-orchestration-evidence-c7319af'
readonly EVIDENCE='/home/jvpanettiere/.pal-p8-inventory-evidence-v5-a5187de'
readonly PROTOCOL='/home/jvpanettiere/pal-p8-inventory-diagnostic-protocol-v5.sh'
readonly PARSER='/home/jvpanettiere/pal-p8-inventory-output-parser-upload.sh'
readonly SOURCE='/home/jvpanettiere/pal-p8-staging-readonly-inventory-v5.sh'
readonly WRAPPER='/home/jvpanettiere/pal-p8-inventory-durable-v5-wrapper-c7319af.sh'
readonly FULL='/home/jvpanettiere/pal-p8-inventory-durable-v5-readback-c7319af.sh'
readonly DIAG='/home/jvpanettiere/pal-p8-inventory-durable-v5-diagnostic-readback-c7319af.sh'

emit(){ printf '%s\n' "$1"; }
fail(){ emit "P8_V5_ORCHESTRATOR_FAIL_${1}"; exit 1; }
sha(){ sha256sum -- "$1" | cut -d' ' -f1; }
owned_file(){ [[ -f "$1" && ! -L "$1" && "$(realpath -e -- "$1")" == "$1" && "$(stat -c %u:%a -- "$1")" == "$(id -u):600" ]]; }
owned_regular(){ [[ -f "$1" && ! -L "$1" && "$(realpath -e -- "$1")" == "$1" && "$(stat -c %u -- "$1")" == "$(id -u)" ]]; }
valid_file(){ owned_file "$1" && [[ "$(stat -c %s -- "$1")" == "$2" && "$(sha "$1")" == "$3" ]] && [[ "$(LC_ALL=C tr -cd '\r' <"$1" | wc -c | tr -d '[:space:]')" == 0 ]] && /usr/bin/bash -n "$1"; }
normalize_extracted(){ local path="$1" size="$2" digest="$3" label="$4"; owned_regular "$path" || fail "${label}_EXTRACTED"; chmod 600 -- "$path" || fail "${label}_MODE"; valid_file "$path" "$size" "$digest" || fail "${label}_EXTRACTED"; }
write_once(){ local path="$1" value="$2"; [[ ! -e "$path" && ! -L "$path" ]] || return 1; (set -o noclobber; printf '%s\n' "$value" >"$path") && chmod 600 -- "$path"; }
install_exact(){ local source="$1" target="$2" size="$3" digest="$4" label="$5"; valid_file "$source" "$size" "$digest" || fail "${label}_SOURCE"; if [[ -e "$target" || -L "$target" ]]; then valid_file "$target" "$size" "$digest" || fail "${label}_CONFLICT"; emit "INSTALL_IDENTICAL_${label}"; else install -m 600 -- "$source" "$target" || fail "${label}_INSTALL"; valid_file "$target" "$size" "$digest" || fail "${label}_VERIFY"; emit "INSTALL_CREATED_${label}"; fi; }
archive_exact(){ local archive="$1" size="$2" digest="$3" root="$4" list="$5" count="$6" label="$7"; owned_file "$archive" || fail "${label}_ARCHIVE"; [[ "$(stat -c %s -- "$archive")" == "$size" && "$(sha "$archive")" == "$digest" ]] || fail "${label}_ARCHIVE"; [[ ! -e "$root" && ! -L "$root" ]] || fail "${label}_ROOT_EXISTS"; local actual; actual=$(tar -tzf "$archive") || fail "${label}_LIST"; [[ "$actual" == "$list" ]] || fail "${label}_MEMBERS"; mkdir -m 700 -- "$root" || fail "${label}_MKDIR"; tar --extract --gzip --file "$archive" --directory "$root" --no-same-owner --no-same-permissions || fail "${label}_EXTRACT"; [[ -d "$root" && ! -L "$root" && "$(realpath -e -- "$root")" == "$root" && "$(stat -c %u:%a -- "$root")" == "$(id -u):700" ]] || fail "${label}_ROOT"; [[ "$(find "$root" -type f -print | wc -l | tr -d '[:space:]')" == "$count" && "$(find "$root" -type l -print | wc -l | tr -d '[:space:]')" == 0 && "$(find "$root" -type d -print | wc -l | tr -d '[:space:]')" == 2 ]] || fail "${label}_TYPES"; }

readonly -a TOOLS=(bash gcloud jq sha256sum stat realpath timeout setsid mkfifo head truncate id cut tr wc chmod mv rm mkdir seq sleep kill env cat tar gzip install cmp find sort printf)
for tool in "${TOOLS[@]}"; do command -v -- "$tool" >/dev/null 2>&1 || fail TOOL; done

[[ ! -e "$CONTROL" && ! -L "$CONTROL" ]] || fail CONTROL_EXISTS
[[ ! -e "$EVIDENCE" && ! -L "$EVIDENCE" ]] || fail EVIDENCE_EXISTS
[[ "$(gcloud auth list --filter='status:ACTIVE' --format='value(account)')" == "$ACCOUNT" ]] || fail ACCOUNT
[[ "$(gcloud config get-value project)" == "$PROJECT" ]] || fail PROJECT

diag_members=$'tools/package8-inventory-diagnostic-protocol-v5.sh\ntools/package8-inventory-durable-v5-diagnostic-readback.sh'
exec_members=$'tools/package8-inventory-diagnostic-protocol-v5.sh\ntools/package8-inventory-output-parser.sh\ntools/package8-inventory-durable-v5-wrapper.sh\ntools/package8-inventory-durable-v5-readback.sh\ntools/package8-staging-readonly-inventory-v5.sh'
archive_exact "$DIAG_ARCHIVE" "$DIAG_ARCHIVE_SIZE" "$DIAG_ARCHIVE_SHA" "$DIAG_VERIFY" "$diag_members" 2 DIAG
archive_exact "$EXEC_ARCHIVE" "$EXEC_ARCHIVE_SIZE" "$EXEC_ARCHIVE_SHA" "$EXEC_VERIFY" "$exec_members" 5 EXEC

normalize_extracted "$DIAG_VERIFY/tools/package8-inventory-diagnostic-protocol-v5.sh" 4476 d35310b59cb1ac2cd618dfba6335588fb7450ed3293e96ba4f968e4e4bcf05d6 DIAG_PROTOCOL
normalize_extracted "$DIAG_VERIFY/tools/package8-inventory-durable-v5-diagnostic-readback.sh" 2384 333ea15734d72d4f360da5a7d6ca1adc750c74ea72cd031996773696a818746f DIAGNOSTIC
normalize_extracted "$EXEC_VERIFY/tools/package8-inventory-diagnostic-protocol-v5.sh" 4476 d35310b59cb1ac2cd618dfba6335588fb7450ed3293e96ba4f968e4e4bcf05d6 EXEC_PROTOCOL
normalize_extracted "$EXEC_VERIFY/tools/package8-inventory-output-parser.sh" 3561 609e74dc5551d3777fd9c09a95c05f55c996b71600ca0f01baa88ed76e0321f0 PARSER
normalize_extracted "$EXEC_VERIFY/tools/package8-inventory-durable-v5-wrapper.sh" 11259 b1977d5297a75f73641f73585492b12147455d85a706a7da67cb9a0c0539508a WRAPPER
normalize_extracted "$EXEC_VERIFY/tools/package8-inventory-durable-v5-readback.sh" 1917 1cbe86df7dec9d98224e6fdb029df9fc5e2ef8bc26e7381204725ca341676fdd FULL
normalize_extracted "$EXEC_VERIFY/tools/package8-staging-readonly-inventory-v5.sh" 44069 9969103e2c9dda18a854cffb210f36e064db918dc0f8753c843cb13511ae61cd SOURCE
cmp -s -- "$DIAG_VERIFY/tools/package8-inventory-diagnostic-protocol-v5.sh" "$EXEC_VERIFY/tools/package8-inventory-diagnostic-protocol-v5.sh" || fail PROTOCOL_MISMATCH

install_exact "$DIAG_VERIFY/tools/package8-inventory-diagnostic-protocol-v5.sh" "$PROTOCOL" 4476 d35310b59cb1ac2cd618dfba6335588fb7450ed3293e96ba4f968e4e4bcf05d6 PROTOCOL
install_exact "$EXEC_VERIFY/tools/package8-inventory-output-parser.sh" "$PARSER" 3561 609e74dc5551d3777fd9c09a95c05f55c996b71600ca0f01baa88ed76e0321f0 PARSER
install_exact "$EXEC_VERIFY/tools/package8-staging-readonly-inventory-v5.sh" "$SOURCE" 44069 9969103e2c9dda18a854cffb210f36e064db918dc0f8753c843cb13511ae61cd SOURCE
install_exact "$EXEC_VERIFY/tools/package8-inventory-durable-v5-wrapper.sh" "$WRAPPER" 11259 b1977d5297a75f73641f73585492b12147455d85a706a7da67cb9a0c0539508a WRAPPER
install_exact "$EXEC_VERIFY/tools/package8-inventory-durable-v5-readback.sh" "$FULL" 1917 1cbe86df7dec9d98224e6fdb029df9fc5e2ef8bc26e7381204725ca341676fdd FULL
install_exact "$DIAG_VERIFY/tools/package8-inventory-durable-v5-diagnostic-readback.sh" "$DIAG" 2384 333ea15734d72d4f360da5a7d6ca1adc750c74ea72cd031996773696a818746f DIAGNOSTIC

[[ ! -e "$EVIDENCE" && ! -L "$EVIDENCE" ]] || fail EVIDENCE_EXISTS
mkdir -m 700 -- "$CONTROL" || fail CONTROL_CREATE
[[ "$(realpath -e -- "$CONTROL")" == "$CONTROL" && "$(stat -c %u:%a -- "$CONTROL")" == "$(id -u):700" ]] || fail CONTROL_CREATE

write_once "$CONTROL/wrapper.invoked" WRAPPER || fail CONTROL_WRITE
wrapper_rc=0; timeout --signal=TERM --kill-after=15s 330s /usr/bin/bash "$WRAPPER" >"$CONTROL/wrapper.stdout" 2>"$CONTROL/wrapper.stderr" || wrapper_rc=$?
chmod 600 "$CONTROL/wrapper.stdout" "$CONTROL/wrapper.stderr"; wrapper_valid=1
[[ $(stat -c %s "$CONTROL/wrapper.stdout") -le 64 && ! -s "$CONTROL/wrapper.stderr" ]] || wrapper_valid=0
wrapper_value=$(<"$CONTROL/wrapper.stdout"); case "$wrapper_value:$wrapper_rc" in P8_INVENTORY_V5_PASS:0|P8_INVENTORY_V5_FAIL:1|'':124|'':129|'':130|'':137|'':143|P8_INVENTORY_V5_FAIL:124|P8_INVENTORY_V5_FAIL:129|P8_INVENTORY_V5_FAIL:130|P8_INVENTORY_V5_FAIL:137|P8_INVENTORY_V5_FAIL:143) ;; *) wrapper_valid=0;; esac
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
diag_value=$(<"$CONTROL/diagnostic.stdout"); case "$diag_value:$diag_rc" in DIAGNOSTIC_V5_COMPLETE_SUCCESS:0|DIAGNOSTIC_V5_COMPLETE_FAIL_STARTUP:0|DIAGNOSTIC_V5_COMPLETE_FAIL_P7_SELF_TEST:0|DIAGNOSTIC_V5_COMPLETE_FAIL_SESSION:0|DIAGNOSTIC_V5_COMPLETE_FAIL_PROPOSED_SA:0|DIAGNOSTIC_V5_COMPLETE_FAIL_INFRASTRUCTURE:0|DIAGNOSTIC_V5_COMPLETE_FAIL_P8_COUNTS:0|DIAGNOSTIC_V5_COMPLETE_FAIL_P7_BINDING:0|DIAGNOSTIC_V5_COMPLETE_FAIL_P6_SCANNER_REVISION:0|DIAGNOSTIC_V5_COMPLETE_FAIL_P6_SCANNER_TRAFFIC:0|DIAGNOSTIC_V5_COMPLETE_FAIL_P6_SCHEDULER:0|DIAGNOSTIC_V5_COMPLETE_FAIL_P6_EVENTARC:0|DIAGNOSTIC_V5_COMPLETE_FAIL_API_CHECKS:0|DIAGNOSTIC_V5_COMPLETE_FAIL_IAM_COUNTS:0|DIAGNOSTIC_V5_COMPLETE_FAIL_MANIFEST:0|DIAGNOSTIC_V5_COMPLETE_FAIL_FINAL_OUTPUT:0|DIAGNOSTIC_V5_CLEANUP_FAILED:0|DIAGNOSTIC_V5_INCOMPLETE:0|DIAGNOSTIC_V5_EMPTY:0|DIAGNOSTIC_V5_INVALID:0|DIAGNOSTIC_V5_CAPPED:0|NOT_STARTED:0|INCOMPLETE:1) ;; *) diag_valid=0;; esac
write_once "$CONTROL/diagnostic.exit" "$diag_rc" || fail CONTROL_WRITE
emit P8_V5_ORCHESTRATION_PRESERVED
if [[ "$wrapper_valid" == 1 && "$full_valid" == 1 && "$diag_valid" == 1 && "$wrapper_rc" == 0 && "$full_first" == PASS && "$diag_value" == DIAGNOSTIC_V5_COMPLETE_SUCCESS ]]; then emit P8_V5_ORCHESTRATION_PASS; exit 0; else emit P8_V5_ORCHESTRATION_FAIL; exit 1; fi
