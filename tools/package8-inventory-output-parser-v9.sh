#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null

readonly INPUT=${1-}
readonly SHA256_BIN='/usr/bin/sha256sum'
readonly CUT_BIN='/usr/bin/cut'

fail() { printf '%s\n' 'P8_INVENTORY_PARSE_FAIL'; exit 1; }
[[ -f "$INPUT" && ! -L "$INPUT" ]] || fail
[[ "$(realpath -e -- "$INPUT")" == "$INPUT" ]] || fail
[[ "$(stat -c %u -- "$INPUT")" == "$(id -u)" ]] || fail
[[ "$(stat -c %s -- "$INPUT")" -le 65536 ]] || fail
mapfile -t lines <"$INPUT" || fail
idx=0
expect_exact() { [[ ${lines[$idx]-} == "$1" ]] || fail; idx=$((idx + 1)); }
expect_re() { [[ ${lines[$idx]-} =~ $1 ]] || fail; idx=$((idx + 1)); }

expect_exact P7_PROCESSOR_SELF_TEST_PASS
expect_exact SESSION_PROJECT_PASS
expect_exact PROPOSED_SA_PRESENT
expect_re '^INVENTORY_MANIFEST_SHA=([0-9a-f]{64})$'; manifest_sha=${BASH_REMATCH[1]}
expect_exact INVENTORY_MANIFEST_ENTRIES=29

readonly -a labels=(
  APIS BILLING FUNCTIONS P6_CVD_SCHEDULER P6_EVENTARC P6_IAM P6_RUN
  P7_FUNCTION_ASSIGNUSERROLEV1 P7_FUNCTION_DISABLEUSERACCOUNTV1
  P7_FUNCTION_GETMYPENDINGACCOUNTOPERATIONV1 P7_FUNCTION_REENABLEUSERACCOUNTV1
  P7_IAM_ASSIGNUSERROLEV1 P7_IAM_DISABLEUSERACCOUNTV1
  P7_IAM_GETMYPENDINGACCOUNTOPERATIONV1 P7_IAM_REENABLEUSERACCOUNTV1
  P7_RUN_ASSIGNUSERROLEV1 P7_RUN_DISABLEUSERACCOUNTV1
  P7_RUN_GETMYPENDINGACCOUNTOPERATIONV1 P7_RUN_REENABLEUSERACCOUNTV1
  PROD_FUNCTIONS PROD_RUN PROJECT_IAM PROPOSED_SA PROPOSED_SA_IAM PROPOSED_SA_KEYS REPOSITORIES RUN_REVISIONS RUN_SERVICES SA_LIST
)
manifest=''
for label in "${labels[@]}"; do
  line=${lines[$idx]-}
  [[ "$line" =~ ^INVENTORY_ENTRY_${label}_SHA=([0-9a-f]{64})\ COUNT=([0-9]+)\ STATE=PRESENT$ ]] || fail
  manifest+="$label|${BASH_REMATCH[1]}|${BASH_REMATCH[2]}|PRESENT"$'\n'
  idx=$((idx + 1))
done
computed=$(printf '%s' "$manifest" | "$SHA256_BIN" | "$CUT_BIN" -d' ' -f1) || fail
[[ "$computed" == "$manifest_sha" ]] || fail

for name in STAGING_FUNCTIONS_SHA STAGING_RUN_SERVICES_SHA STAGING_RUN_REVISIONS_SHA PRODUCTION_FUNCTIONS_SHA PRODUCTION_RUN_SERVICES_SHA; do expect_re "^${name}=[0-9a-f]{64}$"; done
expect_exact P8_STAGING_SERVICE_COUNT=0
expect_exact P8_PRODUCTION_SERVICE_COUNT=0
expect_exact P7_OBSERVED_SERVICE_COUNT=4
expect_exact P7_OBSERVED_REVISION_COUNT=4
expect_re '^P7_ACTIVE_BINDING_AGGREGATE_SHA=[0-9a-f]{64}$'
expect_exact P6_NAMED_RESOURCES_PRESENT
expect_exact P6_SCANNER_REVISION_TRAFFIC_PASS
expect_exact P6_CVD_SCHEDULER_ENABLED
expect_exact P6_EVENTARC_DESTINATION_PASS
expect_re '^REQUIRED_API_ENABLED_COUNT=[0-9]+$'
expect_re '^PROJECT_IAM_MEMBER_COUNT=[0-9]+$'
expect_re '^PROJECT_IAM_SHA=[0-9a-f]{64}$'
expect_re '^P7_SERVICE_IAM_MEMBER_COUNT=[0-9]+$'
expect_re '^P7_SERVICE_IAM_AGGREGATE_SHA=[0-9a-f]{64}$'
expect_re '^P6_SERVICE_IAM_MEMBER_COUNT=[0-9]+$'
expect_re '^P6_SERVICE_IAM_SHA=[0-9a-f]{64}$'
expect_exact PROPOSED_SA_USER_KEY_COUNT=0
expect_exact PROPOSED_SA_IAM_MEMBER_COUNT=0
expect_exact PROPOSED_SA_PROJECT_ROLE_COUNT=1
expect_exact DEPLOYER_PROJECT_LEVEL_ACTAS_BINDING_COUNT=0
expect_exact DEPLOYER_PROJECT_LEVEL_TOKEN_CREATOR_BINDING_COUNT=0
expect_re '^REPOSITORY_COUNT=[0-9]+$'
expect_re '^REPOSITORY_STATE_SHA=[0-9a-f]{64}$'
expect_re '^REQUIRED_API_STATE_SHA=[0-9a-f]{64}$'
expect_re '^BILLING_ENABLED=(TRUE|FALSE)$'
expect_re '^BILLING_BINDING_SHA=[0-9a-f]{64}$'
expect_exact COST_USAGE_INVENTORY_INCOMPLETE_NO_BILLING_REPORT
expect_exact RULE_SOURCE_INVENTORY_INCOMPLETE_NO_TOKEN
expect_exact HOSTING_BYTE_INVENTORY_INCOMPLETE_NO_FIREBASE_API
expect_exact AUTH_CONFIG_INVENTORY_INCOMPLETE_REQUIRES_SEPARATE_GET_BOUNDARY
expect_exact P8_RUNTIME_LOGGING_ONLY_PASS
expect_exact READONLY_INVENTORY_PASS
expect_exact INVENTORY_CLEANUP_PASS
[[ $idx -eq ${#lines[@]} ]] || fail
printf '%s\n' 'P8_INVENTORY_PARSE_PASS'
