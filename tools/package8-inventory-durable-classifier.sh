#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null

readonly EVIDENCE='/home/jvpanettiere/.pal-p8-inventory-evidence-f940ae9'
readonly PARSER='/home/jvpanettiere/pal-p8-inventory-output-parser-upload.sh'
readonly PARSER_SHA='609e74dc5551d3777fd9c09a95c05f55c996b71600ca0f01baa88ed76e0321f0'
readonly WRAPPER='/home/jvpanettiere/pal-p8-inventory-durable-wrapper-6e6d79e.sh'
readonly WRAPPER_SHA='b68d8a6d2bcba44a431bf52f2fbb46ae7e2667c14de95ffa1ebb7c49a21c5a76'
readonly SOURCE='/home/jvpanettiere/pal-p8-staging-readonly-inventory-upload.sh'
readonly SOURCE_SIZE=38272
readonly SOURCE_SHA='9cc5aeb9042166284f722032339d46014e66c9047ae618a680607f8e6ffe43e9'
readonly LIMIT=65536

emit() { printf '%s\n' "$1"; exit 0; }
owned_file() {
  [[ -f "$1" && ! -L "$1" && "$(realpath -e -- "$1")" == "$1" &&
     "$(stat -c %u:%a -- "$1")" == "$(id -u):600" ]]
}
valid_script() {
  owned_file "$1" && [[ "$(sha256sum -- "$1"|cut -d' ' -f1)" == "$2" ]] &&
    [[ "$(LC_ALL=C tr -cd '\r' <"$1"|wc -c|tr -d '[:space:]')" == 0 ]] && /usr/bin/bash -n "$1"
}
legal_failure() {
  case "$1:$2" in
    0:INTERNAL_STARTUP|1:INTERNAL_STARTUP|2:INTERNAL_STARTUP) return 0 ;;
    2:INTERNAL_SA_COUNT|3:INTERNAL_SA_COUNT) return 0 ;;
    3:INTERNAL_P8_COUNTS|3:INTERNAL_P7_BINDING|3:INTERNAL_P6_BINDING|3:INTERNAL_API_CHECKS|3:INTERNAL_IAM_COUNTS|3:INTERNAL_MANIFEST) return 0 ;;
    1:ROOT_PRESENT|1:ROOT_RESOLUTION|1:ROOT_OWNER|1:ACCOUNT|1:PROJECT) return 0 ;;
    2:FUNCTIONS|2:RUN_SERVICES_CENTRAL|2:RUN_SERVICES_EAST|2:RUN_SERVICES_CENTRAL_SCHEMA|2:RUN_SERVICES_EAST_SCHEMA|2:RUN_SERVICES_MERGE|2:RUN_SERVICES_MERGED_SCHEMA|2:RUN_SERVICES_DUPLICATE|2:RUN_REVISIONS_CENTRAL|2:RUN_REVISIONS_EAST|2:RUN_REVISIONS_CENTRAL_SCHEMA|2:RUN_REVISIONS_EAST_SCHEMA|2:RUN_REVISIONS_MERGE|2:RUN_REVISIONS_MERGED_SCHEMA|2:RUN_REVISIONS_DUPLICATE|2:P7_FUNCTION|2:P7_RUN|2:SERVICE_IAM|2:P6_RUN|2:P6_IAM|2:P6_SCHEDULER|2:P6_EVENTARC|2:PROJECT_IAM|2:SERVICES|2:REPOSITORIES|2:BILLING|2:SA_LIST|2:SA_COUNT|2:PROPOSED_SA_AMBIGUOUS|2:SA_DESCRIBE|2:SA_KEYS|2:SA_IAM|2:JSON) return 0 ;;
    3:PROD_FUNCTIONS|3:PROD_RUN_CENTRAL|3:PROD_RUN_EAST|3:PROD_RUN_CENTRAL_SCHEMA|3:PROD_RUN_EAST_SCHEMA|3:PROD_RUN_MERGE|3:PROD_RUN_MERGED_SCHEMA|3:PROD_RUN_DUPLICATE|3:CANONICAL|3:JSON|3:P8_COUNTS|3:P8_STAGING_NONZERO|3:P8_PRODUCTION_NONZERO|3:P7_FUNCTION_LIST_PROCESS|3:P7_FUNCTION_DESCRIBE_PROCESS|3:P7_RUN_SERVICE_PROCESS|3:P7_REVISION_LIST_PROCESS|3:P7_SERVICE_DRIFT|3:P7_FUNCTION_DRIFT|3:P7_ACTIVE_BINDING_DRIFT|3:P7_REVISION_DRIFT|3:P6_REVISION_DRIFT|3:P6_TRAFFIC_DRIFT|3:P6_SCHEDULER_DRIFT|3:P6_EVENTARC_DRIFT|3:REQUIRED_API_DRIFT|3:MANIFEST_LABEL|3:MANIFEST_COUNT|3:MANIFEST_STATE|3:MANIFEST_SORT|3:MANIFEST_CUT|3:MANIFEST_LABEL_SET|3:P7_IAM_AGGREGATE|3:P7_BINDING_AGGREGATE|3:MANIFEST_HASH|3:MANIFEST_ENTRY|3:PROPOSED_SA_UNEXPECTED|3:DEPLOYER_IAM_DRIFT) return 0 ;;
    *) return 1 ;;
  esac
}

valid_script "$PARSER" "$PARSER_SHA" || emit UNRECOGNIZED_OR_INCOMPLETE
valid_script "$WRAPPER" "$WRAPPER_SHA" || emit UNRECOGNIZED_OR_INCOMPLETE
valid_script "$SOURCE" "$SOURCE_SHA" || emit UNRECOGNIZED_OR_INCOMPLETE
[[ "$(stat -c %s -- "$SOURCE")" == "$SOURCE_SIZE" ]] || emit UNRECOGNIZED_OR_INCOMPLETE
[[ -d "$EVIDENCE" && ! -L "$EVIDENCE" && "$(realpath -e -- "$EVIDENCE")" == "$EVIDENCE" &&
   "$(stat -c %u:%a -- "$EVIDENCE")" == "$(id -u):700" ]] || emit UNRECOGNIZED_OR_INCOMPLETE
shopt -s nullglob dotglob; entries=("$EVIDENCE"/*); shopt -u nullglob dotglob
(( ${#entries[@]} == 6 )) || emit UNRECOGNIZED_OR_INCOMPLETE
names=(); for entry in "${entries[@]}"; do names+=("${entry##*/}"); done
[[ "${names[*]}" == 'STARTED cleanup result stage stderr stdout' ]] || emit UNRECOGNIZED_OR_INCOMPLETE
for name in STARTED cleanup result stage stderr stdout; do owned_file "$EVIDENCE/$name" || emit UNRECOGNIZED_OR_INCOMPLETE; done
[[ "$(<"$EVIDENCE/STARTED")" == STARTED && "$(<"$EVIDENCE/stage")" == COMPLETE &&
   "$(<"$EVIDENCE/cleanup")" == INVENTORY_EVIDENCE_CLEANUP_PASS &&
   "$(<"$EVIDENCE/result")" == P8_INVENTORY_WRAPPER_FAIL ]] || emit UNRECOGNIZED_OR_INCOMPLETE
out_size=$(stat -c %s -- "$EVIDENCE/stdout") || emit UNRECOGNIZED_OR_INCOMPLETE
err_size=$(stat -c %s -- "$EVIDENCE/stderr") || emit UNRECOGNIZED_OR_INCOMPLETE
[[ "$out_size" =~ ^[0-9]+$ && "$err_size" =~ ^[0-9]+$ ]] || emit UNRECOGNIZED_OR_INCOMPLETE
(( out_size <= LIMIT && err_size <= LIMIT )) || emit UNRECOGNIZED_OR_INCOMPLETE
(( err_size == 0 )) || emit STDERR_NONEMPTY
(( out_size > 0 )) || emit STDOUT_EMPTY
(( out_size < LIMIT )) || emit OUTPUT_AT_CAP

parser_result=$(/usr/bin/bash "$PARSER" "$EVIDENCE/stdout" || true)
[[ "$parser_result" != P8_INVENTORY_PARSE_PASS ]] || emit PARSER_VALID_BUT_WRAPPER_FAILED
mapfile -t lines <"$EVIDENCE/stdout" || emit UNRECOGNIZED_OR_INCOMPLETE
cleanup_line=${lines[-1]-}
[[ "$cleanup_line" == INVENTORY_CLEANUP_PASS ]] || emit UNRECOGNIZED_OR_INCOMPLETE
if (( ${#lines[@]} == 1 )); then emit MILESTONE_BEFORE_P7; fi
previous=${lines[-2]-}
if [[ "$previous" != INVENTORY_FAIL_* ]]; then
  case "${#lines[@]}:${lines[*]}" in
    '2:P7_PROCESSOR_SELF_TEST_PASS INVENTORY_CLEANUP_PASS') emit MILESTONE_AFTER_P7 ;;
    '3:P7_PROCESSOR_SELF_TEST_PASS SESSION_PROJECT_PASS INVENTORY_CLEANUP_PASS') emit MILESTONE_AFTER_SESSION ;;
    '4:P7_PROCESSOR_SELF_TEST_PASS SESSION_PROJECT_PASS PROPOSED_SA_ABSENT INVENTORY_CLEANUP_PASS'|'4:P7_PROCESSOR_SELF_TEST_PASS SESSION_PROJECT_PASS PROPOSED_SA_PRESENT INVENTORY_CLEANUP_PASS') emit MILESTONE_AFTER_PROPOSED_SA ;;
    *) emit UNRECOGNIZED_OR_INCOMPLETE ;;
  esac
fi
[[ "$previous" =~ ^INVENTORY_FAIL_([A-Z0-9_]+)$ ]] || emit UNRECOGNIZED_OR_INCOMPLETE
suffix=${BASH_REMATCH[1]}; prefix_count=$((${#lines[@]} - 2))
case "$prefix_count" in
  0) ;;
  1) [[ "${lines[0]}" == P7_PROCESSOR_SELF_TEST_PASS ]] || emit UNRECOGNIZED_OR_INCOMPLETE ;;
  2) [[ "${lines[0]}" == P7_PROCESSOR_SELF_TEST_PASS && "${lines[1]}" == SESSION_PROJECT_PASS ]] || emit UNRECOGNIZED_OR_INCOMPLETE ;;
  3) [[ "${lines[0]}" == P7_PROCESSOR_SELF_TEST_PASS && "${lines[1]}" == SESSION_PROJECT_PASS && ( "${lines[2]}" == PROPOSED_SA_ABSENT || "${lines[2]}" == PROPOSED_SA_PRESENT ) ]] || emit UNRECOGNIZED_OR_INCOMPLETE ;;
  *) emit UNRECOGNIZED_OR_INCOMPLETE ;;
esac
legal_failure "$prefix_count" "$suffix" || emit UNRECOGNIZED_OR_INCOMPLETE
emit "SOURCE_FIXED_FAIL_${suffix}"
