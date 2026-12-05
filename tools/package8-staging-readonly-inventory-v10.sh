#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null

readonly STAGING_PROJECT='pal-safety-hub-staging'
readonly PRODUCTION_PROJECT='pal-safety-hub'
readonly EXPECTED_ACCOUNT='jvpanettiere@gmail.com'
readonly REGION_CENTRAL='us-central1'
readonly REGION_EAST='us-east1'
readonly INVENTORY_ROOT='/tmp/pal-p8-readonly-inventory-v10-5521415'
readonly PROPOSED_SA='pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'
readonly P7_SA='pal-staging-account-admin@pal-safety-hub-staging.iam.gserviceaccount.com'
readonly P6_SCANNER_SA='pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com'
readonly P6_UNSCANNED_BUCKET='pal-safety-hub-staging-clamav-unscanned'
readonly P7_FUNCTION_LIST_FILTER='if type != "array" or (all(.[]; type == "object" and (.name | type == "string")) | not) then error("schema") else [.[] | select(.name == $name)] | length end'
readonly P7_FUNCTION_DESCRIBE_FILTER='if type != "object" or (.name | type) != "string" or (.state | type) != "string" or ((.buildConfig.runtime // .runtime // "") | type) != "string" or ((.labels // {}) | type) != "object" or ((.serviceConfig.serviceAccountEmail // "") | type) != "string" then error("schema") else .name == $name and .state == "ACTIVE" and (.buildConfig.runtime // .runtime // "") == "nodejs22" and (.labels."deployment-codebase" // .labels."firebase-functions-codebase" // .labels.codebase // "") == "account-admin-v1" and (.serviceConfig.serviceAccountEmail // "") == $sa end'
readonly P7_RUN_SERVICE_FILTER='if type != "object" or (.status | type) != "object" or ((.metadata.name // .name // "") | type) != "string" or (.status.latestReadyRevisionName | type) != "string" or (.status.traffic | type) != "array" or (all(.status.traffic[]; type == "object" and (.revisionName | type) == "string" and (.percent | type) == "number" and .percent >= 0 and .percent <= 100) | not) then error("schema") else (.metadata.name // .name // "") as $actual_service | .status.latestReadyRevisionName as $actual_revision | [.status.traffic[] | select(.percent > 0) | {revisionName,percent}] as $positive_traffic | ($actual_service == $service and $actual_revision == $revision and $positive_traffic == [{revisionName:$revision,percent:100}]) end'
readonly P7_REVISION_LIST_FILTER='if type != "array" or (all(.[]; type == "object" and ((.metadata.name // .name // "") | type == "string")) | not) then error("schema") else [.[] | select((.metadata.name // .name // "") == $name)] | length end'
readonly P6_LATEST_READY_FILTER='if type != "object" or (.status | type) != "object" or (.status.latestReadyRevisionName | type) != "string" then error("schema") else .status.latestReadyRevisionName == "pal-staging-malware-scanner-00015-qvl" end'
readonly P6_SERVING_TRAFFIC_FILTER='if type != "object" or (.status | type) != "object" or (.status.traffic | type) != "array" or (.status.traffic | length) != 1 or (.status.traffic[0] | type) != "object" or (.status.traffic[0].revisionName | type) != "string" or (.status.traffic[0].percent | type) != "number" or (.status.traffic[0].percent | floor) != .status.traffic[0].percent then error("schema") else .status.traffic[0] == {revisionName:"pal-staging-malware-scanner-00010-p6g",percent:100} end'
readonly INVENTORY_MODE="${PAL_P8_INVENTORY_MODE-}"
readonly DIAGNOSTIC_MODE="${PAL_P8_DIAGNOSTIC_MODE-}"

case "$INVENTORY_MODE" in
  scheduler-self-test-only|self-test-only|inventory) ;;
  *) printf '%s\n' 'INVENTORY_FAIL_MODE'; exit 1 ;;
esac
case "$DIAGNOSTIC_MODE" in ''|fixed-fd3-v10) ;; *) printf '%s\n' 'INVENTORY_FAIL_MODE'; exit 1 ;; esac

readonly -a P8_SERVICES=(
  createemployeelinkpendingv1 approveemployeelinkv1 revokeemployeelinkv1
  relinkemployeeidentityv1 resumemyemployeelinkoperationv1
  getmylinkedemployeecenterv2 submitlinkedemployeefieldformv2
)
readonly -a P7_FUNCTION_IDS=(
  assignUserRoleV1 disableUserAccountV1 reenableUserAccountV1
  getMyPendingAccountOperationV1
)
readonly -a P7_RUN_SERVICES=(
  assignuserrolev1 disableuseraccountv1 reenableuseraccountv1
  getmypendingaccountoperationv1
)
readonly -a P7_REVISIONS=(
  assignuserrolev1-00004-qec disableuseraccountv1-00004-qic
  reenableuseraccountv1-00004-xiz getmypendingaccountoperationv1-00004-yel
)
readonly -a P6_RUN_SERVICES=(pal-staging-malware-scanner)
readonly -a P6_CVD_SCHEDULERS=(pal-staging-cvd-update)
readonly -a P6_EVENTARC=(pal-staging-malware-scan)

[[ ${#P7_FUNCTION_IDS[@]} -eq ${#P7_RUN_SERVICES[@]} && ${#P7_RUN_SERVICES[@]} -eq ${#P7_REVISIONS[@]} ]] || {
  printf '%s\n' 'INVENTORY_FAIL_P7_MAPPING'
  exit 1
}

# Scheduler classification returns only finite tokens; raw state never enters Bash.
readonly P6_CVD_SCHEDULER_FILTER='if length != 1 then error("schema") else .[0] | if type != "object" then error("schema") elif ([.name,.state,.schedule,.timeZone,.httpTarget.uri,.httpTarget.httpMethod,.httpTarget.oauthToken.serviceAccountEmail,.httpTarget.oauthToken.scope] | all(.[]; type == "string" and length > 0) | not) then error("schema") else if .name == "projects/pal-safety-hub-staging/locations/us-east1/jobs/pal-staging-cvd-update" and .state == "ENABLED" and .schedule == "0 */4 * * *" and .timeZone == "Etc/UTC" and .httpTarget.uri == "https://us-east1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/pal-safety-hub-staging/jobs/pal-staging-cvd-update:run" and .httpTarget.httpMethod == "POST" and .httpTarget.oauthToken.serviceAccountEmail == "pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com" and .httpTarget.oauthToken.scope == "https://www.googleapis.com/auth/cloud-platform" and (.httpTarget | has("oidcToken") | not) and (.httpTarget | has("body") | not) then "ENABLED" else "DRIFT" end end end'
p6_scheduler_classify() {
  local value
  # Bound and encode output before Bash capture, preserving NUL and LF bytes.
  if value="$(set -o pipefail; jq -sr "$P6_CVD_SCHEDULER_FILTER" 2>/dev/null | head -c 65 | od -An -v -tx1 | tr -d ' \n')"; then
    case "$value" in
      454e41424c45440a) printf '%s\n' P6_CVD_SCHEDULER_PASS; return 0 ;;
      44524946540a) printf '%s\n' P6_CVD_SCHEDULER_DRIFT; return 1 ;;
    esac
  fi
  printf '%s\n' P6_CVD_SCHEDULER_PROCESS
  return 1
}
p6_scheduler_self_test() {
  local fixture expected result rc
  while IFS='|' read -r expected fixture; do
    rc=0; result=$(p6_scheduler_classify <<<"$fixture") || rc=$?
    case "$expected:$result:$rc" in
      PASS:P6_CVD_SCHEDULER_PASS:0|DRIFT:P6_CVD_SCHEDULER_DRIFT:1|PROCESS:P6_CVD_SCHEDULER_PROCESS:1) ;;
      *) printf '%s\n' P6_CVD_SCHEDULER_SELF_TEST_FAIL; return 1 ;;
    esac
  done <<'P8_SCHEDULER_FIXTURES'
PASS|{"name":"projects/pal-safety-hub-staging/locations/us-east1/jobs/pal-staging-cvd-update","state":"ENABLED","schedule":"0 */4 * * *","timeZone":"Etc/UTC","httpTarget":{"uri":"https://us-east1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/pal-safety-hub-staging/jobs/pal-staging-cvd-update:run","httpMethod":"POST","oauthToken":{"serviceAccountEmail":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","scope":"https://www.googleapis.com/auth/cloud-platform"}}}
DRIFT|{"name":"projects/pal-safety-hub-staging/locations/us-east1/jobs/pal-staging-cvd-update","state":"PAUSED","schedule":"0 */4 * * *","timeZone":"Etc/UTC","httpTarget":{"uri":"https://us-east1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/pal-safety-hub-staging/jobs/pal-staging-cvd-update:run","httpMethod":"POST","oauthToken":{"serviceAccountEmail":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","scope":"https://www.googleapis.com/auth/cloud-platform"}}}
DRIFT|{"name":"projects/pal-safety-hub-staging/locations/us-east1/jobs/pal-staging-cvd-update","state":"secret@example.invalid /private/token","schedule":"0 */4 * * *","timeZone":"Etc/UTC","httpTarget":{"uri":"https://us-east1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/pal-safety-hub-staging/jobs/pal-staging-cvd-update:run","httpMethod":"POST","oauthToken":{"serviceAccountEmail":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","scope":"https://www.googleapis.com/auth/cloud-platform"}}}
DRIFT|{"name":"projects/pal-safety-hub-staging/locations/us-east1/jobs/pal-staging-cvd-update","state":"ENABLED","schedule":"* * * * *","timeZone":"Etc/UTC","httpTarget":{"uri":"https://us-east1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/pal-safety-hub-staging/jobs/pal-staging-cvd-update:run","httpMethod":"POST","oauthToken":{"serviceAccountEmail":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","scope":"https://www.googleapis.com/auth/cloud-platform"}}}
DRIFT|{"name":"projects/pal-safety-hub-staging/locations/us-east1/jobs/pal-staging-cvd-update","state":"ENABLED","schedule":"0 */4 * * *","timeZone":"UTC","httpTarget":{"uri":"https://us-east1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/pal-safety-hub-staging/jobs/pal-staging-cvd-update:run","httpMethod":"POST","oauthToken":{"serviceAccountEmail":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","scope":"https://www.googleapis.com/auth/cloud-platform"}}}
DRIFT|{"name":"projects/pal-safety-hub-staging/locations/us-east1/jobs/pal-staging-cvd-update","state":"ENABLED","schedule":"0 */4 * * *","timeZone":"Etc/UTC","httpTarget":{"uri":"https://us-east1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/pal-safety-hub-staging/jobs/pal-staging-cvd-update:run?wrong","httpMethod":"POST","oauthToken":{"serviceAccountEmail":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","scope":"https://www.googleapis.com/auth/cloud-platform"}}}
DRIFT|{"name":"projects/pal-safety-hub-staging/locations/us-east1/jobs/pal-staging-cvd-update","state":"ENABLED","schedule":"0 */4 * * *","timeZone":"Etc/UTC","httpTarget":{"uri":"https://us-east1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/pal-safety-hub-staging/jobs/pal-staging-cvd-update:run","httpMethod":"GET","oauthToken":{"serviceAccountEmail":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","scope":"https://www.googleapis.com/auth/cloud-platform"}}}
DRIFT|{"name":"projects/pal-safety-hub-staging/locations/us-east1/jobs/pal-staging-cvd-update","state":"ENABLED","schedule":"0 */4 * * *","timeZone":"Etc/UTC","httpTarget":{"uri":"https://us-east1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/pal-safety-hub-staging/jobs/pal-staging-cvd-update:run","httpMethod":"POST","oauthToken":{"serviceAccountEmail":"wrong@example.invalid","scope":"https://www.googleapis.com/auth/cloud-platform"}}}
DRIFT|{"name":"projects/pal-safety-hub-staging/locations/us-east1/jobs/pal-staging-cvd-update","state":"ENABLED","schedule":"0 */4 * * *","timeZone":"Etc/UTC","httpTarget":{"uri":"https://us-east1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/pal-safety-hub-staging/jobs/pal-staging-cvd-update:run","httpMethod":"POST","oauthToken":{"serviceAccountEmail":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","scope":"https://www.googleapis.com/auth/cloud-platform"},"body":""}}
DRIFT|{"name":"projects/pal-safety-hub-staging/locations/us-east1/jobs/pal-staging-cvd-update","state":"ENABLED","schedule":"0 */4 * * *","timeZone":"Etc/UTC","httpTarget":{"uri":"https://us-east1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/pal-safety-hub-staging/jobs/pal-staging-cvd-update:run","httpMethod":"POST","oauthToken":{"serviceAccountEmail":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","scope":"https://www.googleapis.com/auth/cloud-platform"},"oidcToken":{}}}
PROCESS|{}
PROCESS|{"name":"projects/pal-safety-hub-staging/locations/us-east1/jobs/pal-staging-cvd-update","state":null,"schedule":"0 */4 * * *","timeZone":"Etc/UTC","httpTarget":{"uri":"https://us-east1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/pal-safety-hub-staging/jobs/pal-staging-cvd-update:run","httpMethod":"POST","oauthToken":{"serviceAccountEmail":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","scope":"https://www.googleapis.com/auth/cloud-platform"}}}
PROCESS|{"name":"projects/pal-safety-hub-staging/locations/us-east1/jobs/pal-staging-cvd-update","state":42,"schedule":"0 */4 * * *","timeZone":"Etc/UTC","httpTarget":{"uri":"https://us-east1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/pal-safety-hub-staging/jobs/pal-staging-cvd-update:run","httpMethod":"POST","oauthToken":{"serviceAccountEmail":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","scope":"https://www.googleapis.com/auth/cloud-platform"}}}
PROCESS|{"name":"projects/pal-safety-hub-staging/locations/us-east1/jobs/pal-staging-cvd-update","state":"","schedule":"0 */4 * * *","timeZone":"Etc/UTC","httpTarget":{"uri":"https://us-east1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/pal-safety-hub-staging/jobs/pal-staging-cvd-update:run","httpMethod":"POST","oauthToken":{"serviceAccountEmail":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","scope":"https://www.googleapis.com/auth/cloud-platform"}}}
PROCESS|[]
PROCESS|{"state":
PROCESS|{"name":"projects/pal-safety-hub-staging/locations/us-east1/jobs/pal-staging-cvd-update","state":"ENABLED","schedule":"0 */4 * * *","timeZone":"Etc/UTC","httpTarget":{"uri":"https://us-east1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/pal-safety-hub-staging/jobs/pal-staging-cvd-update:run","httpMethod":"POST","oauthToken":{"serviceAccountEmail":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","scope":"https://www.googleapis.com/auth/cloud-platform"}}} {"name":"projects/pal-safety-hub-staging/locations/us-east1/jobs/pal-staging-cvd-update","state":"ENABLED","schedule":"0 */4 * * *","timeZone":"Etc/UTC","httpTarget":{"uri":"https://us-east1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/pal-safety-hub-staging/jobs/pal-staging-cvd-update:run","httpMethod":"POST","oauthToken":{"serviceAccountEmail":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","scope":"https://www.googleapis.com/auth/cloud-platform"}}}
P8_SCHEDULER_FIXTURES
  printf '%s\n' P6_CVD_SCHEDULER_SELF_TEST_PASS
}
if [[ "$INVENTORY_MODE" == scheduler-self-test-only ]]; then
  p6_scheduler_self_test
  exit $?
fi

readonly P6_EVENTARC_FILTER='if length != 1 then error("schema") else .[0] | if type != "object" then error("schema") elif ([.name,.serviceAccount,.destination.cloudRun.service,.destination.cloudRun.region,.eventDataContentType] | all(.[]; type == "string" and length > 0) | not) or (.eventFilters|type)!="array" then error("schema") elif (all(.eventFilters[]; type=="object" and (.attribute|type)=="string" and (.value|type)=="string" and ((has("operator")|not) or (.operator|type)=="string"))|not) then error("schema") elif (.destination.cloudRun|has("path")) and (.destination.cloudRun.path|type)!="string" then error("schema") else if .name=="projects/pal-safety-hub-staging/locations/us-east1/triggers/pal-staging-malware-scan" and .serviceAccount=="pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com" and .destination.cloudRun.service=="pal-staging-malware-scanner" and .destination.cloudRun.region=="us-east1" and (.destination.cloudRun|has("path")|not) and .eventDataContentType=="application/json" and ([.eventFilters[]|{attribute,value}]|sort_by(.attribute))==[{"attribute":"bucket","value":"pal-safety-hub-staging-clamav-unscanned"},{"attribute":"type","value":"google.cloud.storage.object.v1.finalized"}] and all(.eventFilters[];has("operator")|not) then "PASS" else "DRIFT" end end end'
p6_eventarc_classify() {
  local value
  if value="$(set -o pipefail; jq -sr "$P6_EVENTARC_FILTER" 2>/dev/null | head -c 65 | od -An -v -tx1 | tr -d ' \n')"; then
    case "$value" in
      504153530a) printf '%s\n' P6_EVENTARC_PASS; return 0 ;;
      44524946540a) printf '%s\n' P6_EVENTARC_DRIFT; return 1 ;;
    esac
  fi
  printf '%s\n' P6_EVENTARC_PROCESS; return 1
}
p6_eventarc_self_test() {
  local expected fixture value rc
  while IFS='|' read -r expected fixture; do
    rc=0; value=$(printf '%s' "$fixture" | p6_eventarc_classify) || rc=$?
    case "$expected:$value:$rc" in PASS:P6_EVENTARC_PASS:0|DRIFT:P6_EVENTARC_DRIFT:1|PROCESS:P6_EVENTARC_PROCESS:1) ;; *) return 1;; esac
  done <<'P8_EVENTARC_FIXTURES'
PASS|{"name":"projects/pal-safety-hub-staging/locations/us-east1/triggers/pal-staging-malware-scan","serviceAccount":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","destination":{"cloudRun":{"service":"pal-staging-malware-scanner","region":"us-east1"}},"eventFilters":[{"attribute":"bucket","value":"pal-safety-hub-staging-clamav-unscanned"},{"attribute":"type","value":"google.cloud.storage.object.v1.finalized"}],"eventDataContentType":"application/json"}
PASS|{"name":"projects/pal-safety-hub-staging/locations/us-east1/triggers/pal-staging-malware-scan","serviceAccount":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","destination":{"cloudRun":{"service":"pal-staging-malware-scanner","region":"us-east1"}},"eventFilters":[{"attribute":"type","value":"google.cloud.storage.object.v1.finalized"},{"attribute":"bucket","value":"pal-safety-hub-staging-clamav-unscanned"}],"eventDataContentType":"application/json"}
DRIFT|{"name":"secret@example.invalid","serviceAccount":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","destination":{"cloudRun":{"service":"pal-staging-malware-scanner","region":"us-east1"}},"eventFilters":[{"attribute":"bucket","value":"pal-safety-hub-staging-clamav-unscanned"},{"attribute":"type","value":"google.cloud.storage.object.v1.finalized"}],"eventDataContentType":"application/json"}
DRIFT|{"name":"projects/pal-safety-hub-staging/locations/us-east1/triggers/pal-staging-malware-scan","serviceAccount":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","destination":{"cloudRun":{"service":"pal-staging-malware-scanner","region":"us-east1"}},"eventFilters":[{"attribute":"bucket","value":"pal-safety-hub-staging-clamav-unscanned"},{"attribute":"type","value":"google.cloud.storage.object.v1.finalized"},{"attribute":"bucket","value":"pal-safety-hub-staging-clamav-unscanned"}],"eventDataContentType":"application/json"}
DRIFT|{"name":"projects/pal-safety-hub-staging/locations/us-east1/triggers/pal-staging-malware-scan","serviceAccount":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","destination":{"cloudRun":{"service":"pal-staging-malware-scanner","region":"us-east1"}},"eventFilters":[],"eventDataContentType":"application/json"}
DRIFT|{"name":"projects/pal-safety-hub-staging/locations/us-east1/triggers/pal-staging-malware-scan","serviceAccount":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","destination":{"cloudRun":{"service":"pal-staging-malware-scanner","region":"us-east1"}},"eventFilters":[{"attribute":"bucket","value":"wrong"},{"attribute":"type","value":"google.cloud.storage.object.v1.finalized"}],"eventDataContentType":"application/json"}
DRIFT|{"name":"projects/pal-safety-hub-staging/locations/us-east1/triggers/pal-staging-malware-scan","serviceAccount":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","destination":{"cloudRun":{"service":"pal-staging-malware-scanner","region":"us-east1"}},"eventFilters":[{"attribute":"bucket","value":"pal-safety-hub-staging-clamav-unscanned","operator":""},{"attribute":"type","value":"google.cloud.storage.object.v1.finalized"}],"eventDataContentType":"application/json"}
DRIFT|{"name":"projects/pal-safety-hub-staging/locations/us-east1/triggers/pal-staging-malware-scan","serviceAccount":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","destination":{"cloudRun":{"service":"pal-staging-malware-scanner","region":"us-east1"}},"eventFilters":[{"attribute":"bucket","value":"pal-safety-hub-staging-clamav-unscanned","operator":"match-path-pattern"},{"attribute":"type","value":"google.cloud.storage.object.v1.finalized"}],"eventDataContentType":"application/json"}
DRIFT|{"name":"projects/pal-safety-hub-staging/locations/us-east1/triggers/pal-staging-malware-scan","serviceAccount":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","destination":{"cloudRun":{"service":"pal-staging-malware-scanner","region":"us-east1","path":"/"}},"eventFilters":[{"attribute":"bucket","value":"pal-safety-hub-staging-clamav-unscanned"},{"attribute":"type","value":"google.cloud.storage.object.v1.finalized"}],"eventDataContentType":"application/json"}
DRIFT|{"name":"projects/pal-safety-hub-staging/locations/us-east1/triggers/pal-staging-malware-scan","serviceAccount":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","destination":{"cloudRun":{"service":"pal-staging-malware-scanner","region":"us-east1"}},"eventFilters":[{"attribute":"bucket","value":"pal-safety-hub-staging-clamav-unscanned"},{"attribute":"type","value":"google.cloud.storage.object.v1.finalized"}],"eventDataContentType":"other"}
DRIFT|{"name":"projects/pal-safety-hub-staging/locations/us-east1/triggers/pal-staging-malware-scan","serviceAccount":"other","destination":{"cloudRun":{"service":"pal-staging-malware-scanner","region":"us-east1"}},"eventFilters":[{"attribute":"bucket","value":"pal-safety-hub-staging-clamav-unscanned"},{"attribute":"type","value":"google.cloud.storage.object.v1.finalized"}],"eventDataContentType":"application/json"}
DRIFT|{"name":"projects/pal-safety-hub-staging/locations/us-east1/triggers/pal-staging-malware-scan","serviceAccount":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","destination":{"cloudRun":{"service":"other","region":"us-east1"}},"eventFilters":[{"attribute":"bucket","value":"pal-safety-hub-staging-clamav-unscanned"},{"attribute":"type","value":"google.cloud.storage.object.v1.finalized"}],"eventDataContentType":"application/json"}
PROCESS|{}
PROCESS|{"name":"projects/pal-safety-hub-staging/locations/us-east1/triggers/pal-staging-malware-scan","serviceAccount":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","destination":{"cloudRun":{"service":"pal-staging-malware-scanner","region":"us-east1"}},"eventFilters":{},"eventDataContentType":"application/json"}
PROCESS|{"name":"projects/pal-safety-hub-staging/locations/us-east1/triggers/pal-staging-malware-scan","serviceAccount":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","destination":{"cloudRun":{"service":"pal-staging-malware-scanner","region":"us-east1"}},"eventFilters":[null],"eventDataContentType":"application/json"}
PROCESS|{"name":"projects/pal-safety-hub-staging/locations/us-east1/triggers/pal-staging-malware-scan","serviceAccount":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","destination":{"cloudRun":{"service":"pal-staging-malware-scanner","region":"us-east1"}},"eventFilters":[{"attribute":"bucket","value":"pal-safety-hub-staging-clamav-unscanned"},{"attribute":"type","value":"google.cloud.storage.object.v1.finalized"}],"eventDataContentType":null}
PROCESS|{"name":
PROCESS|{"name":"projects/pal-safety-hub-staging/locations/us-east1/triggers/pal-staging-malware-scan","serviceAccount":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","destination":{"cloudRun":{"service":"pal-staging-malware-scanner","region":"us-east1"}},"eventFilters":[{"attribute":"bucket","value":"pal-safety-hub-staging-clamav-unscanned"},{"attribute":"type","value":"google.cloud.storage.object.v1.finalized"}],"eventDataContentType":"application/json"} {"name":"projects/pal-safety-hub-staging/locations/us-east1/triggers/pal-staging-malware-scan","serviceAccount":"pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com","destination":{"cloudRun":{"service":"pal-staging-malware-scanner","region":"us-east1"}},"eventFilters":[{"attribute":"bucket","value":"pal-safety-hub-staging-clamav-unscanned"},{"attribute":"type","value":"google.cloud.storage.object.v1.finalized"}],"eventDataContentType":"application/json"}
P8_EVENTARC_FIXTURES
  printf '%s\n' P6_EVENTARC_SELF_TEST_PASS
}

created_root=0
failure_emitted=0
processing_stage=STARTUP
diagnostic_state=0
diagnostic_event() {
  [[ "$DIAGNOSTIC_MODE" == fixed-fd3-v10 ]] || return 0
  case "$1" in
    P7_SELF_TEST_PASS|SESSION_PASS|PROPOSED_SA_ABSENT|PROPOSED_SA_PRESENT|STAGE_P8_COUNTS|STAGE_P7_BINDING|STAGE_P6_SCANNER_REVISION|STAGE_P6_SCANNER_TRAFFIC|STAGE_P6_CVD_SCHEDULER|STAGE_P6_EVENTARC|STAGE_API_CHECKS|STAGE_IAM_COUNTS|STAGE_MANIFEST|FAIL_STARTUP|FAIL_P7_SELF_TEST|FAIL_SESSION|FAIL_PROPOSED_SA|FAIL_INFRASTRUCTURE|FAIL_P6_EVENTARC_PROCESS|FAIL_P6_EVENTARC_DRIFT|FAIL_PROCESSING|FAIL_P6_CVD_SCHEDULER_PROCESS|FAIL_P6_CVD_SCHEDULER_DRIFT|FAIL_FINAL_OUTPUT|SOURCE_SUCCESS|CLEANUP_PASS|CLEANUP_FAIL) ;;
    *) return 1 ;;
  esac
  printf 'P8_DIAG_V10 %s\n' "$1" >&3
}
diagnostic_failure() {
  case "$diagnostic_state" in
    0) [[ "$processing_stage" == STARTUP ]] && diagnostic_event FAIL_STARTUP || diagnostic_event FAIL_P7_SELF_TEST ;;
    1) diagnostic_event FAIL_SESSION ;;
    2) diagnostic_event FAIL_PROPOSED_SA ;;
    3) case "$processing_stage" in FINAL_OUTPUT) diagnostic_event FAIL_FINAL_OUTPUT;; P8_COUNTS|P7_BINDING|P6_SCANNER_REVISION|P6_SCANNER_TRAFFIC|P6_CVD_SCHEDULER|P6_EVENTARC|API_CHECKS|IAM_COUNTS|MANIFEST) diagnostic_event FAIL_PROCESSING;; *) diagnostic_event FAIL_INFRASTRUCTURE;; esac ;;
    *) return 1 ;;
  esac
}
cleanup() {
  local rc=$?
  if [[ $created_root -eq 1 ]]; then
    if [[ "$(realpath -e -- "$INVENTORY_ROOT" 2>/dev/null || true)" != "$INVENTORY_ROOT" ]] ||
       [[ ! -d "$INVENTORY_ROOT" ]] || [[ -L "$INVENTORY_ROOT" ]] ||
       [[ "$(stat -c %u -- "$INVENTORY_ROOT" 2>/dev/null || true)" != "$(id -u)" ]]; then
      diagnostic_event CLEANUP_FAIL || true
      printf '%s\n' 'INVENTORY_CLEANUP_FAIL'
      exit 97
    fi
    rm -rf -- "$INVENTORY_ROOT"
    if [[ -e "$INVENTORY_ROOT" || -L "$INVENTORY_ROOT" ]]; then
      diagnostic_event CLEANUP_FAIL || true
      printf '%s\n' 'INVENTORY_CLEANUP_FAIL'
      exit 97
    fi
  fi
  if [[ "$INVENTORY_MODE" != self-test-only ]]; then diagnostic_event CLEANUP_PASS || true; fi
  [[ "$INVENTORY_MODE" == self-test-only ]] || printf '%s\n' 'INVENTORY_CLEANUP_PASS'
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

fail() { failure_emitted=1; case "$1" in
  P6_EVENTARC_PROCESS) diagnostic_event FAIL_P6_EVENTARC_PROCESS || true ;;
  P6_EVENTARC_DRIFT) diagnostic_event FAIL_P6_EVENTARC_DRIFT || true ;;
  P6_CVD_SCHEDULER_PROCESS) diagnostic_event FAIL_P6_CVD_SCHEDULER_PROCESS || true ;;
  P6_CVD_SCHEDULER_DRIFT) diagnostic_event FAIL_P6_CVD_SCHEDULER_DRIFT || true ;;
  *) diagnostic_failure || true ;;
esac; printf '%s\n' "INVENTORY_FAIL_$1"; exit 1; }
internal_error() {
  if [[ $failure_emitted -ne 1 ]]; then diagnostic_failure || true; printf '%s\n' "INVENTORY_FAIL_INTERNAL_${processing_stage}"; fi
  exit 1
}
trap internal_error ERR
hash_file() { sha256sum -- "$1" | cut -d' ' -f1; }
json_ok() { jq -e . "$1" >/dev/null 2>&1 || fail JSON; }
jq_capture() {
  local label variable value
  label=$1; variable=$2; shift 2
  value="$(jq "$@")" || fail "$label"
  printf -v "$variable" '%s' "$value"
}
uint_capture() {
  local label variable
  label=$1; variable=$2; shift 2
  jq_capture "$label" "$variable" "$@"
  [[ "${!variable}" =~ ^[0-9]+$ ]] || fail "$label"
}
hash_capture() {
  local label variable file value
  label=$1; variable=$2; file=$3
  value="$(hash_file "$file")" || fail "$label"
  [[ "$value" =~ ^[0-9a-f]{64}$ ]] || fail "$label"
  printf -v "$variable" '%s' "$value"
}
manifest_add() {
  local label=$1 file=$2 count=$3 state=$4 digest
  [[ "$label" =~ ^[A-Z0-9_]+$ ]] || fail MANIFEST_LABEL
  [[ "$count" =~ ^[0-9]+$ ]] || fail MANIFEST_COUNT
  [[ "$state" =~ ^[A-Z0-9_]+$ ]] || fail MANIFEST_STATE
  hash_capture MANIFEST_ENTRY digest "$file"
  printf '%s|%s|%s|%s\n' "$label" "$digest" "$count" "$state" >>"$INVENTORY_ROOT/manifest.unsorted"
}
validate_hash_lines() {
  local label=$1 file=$2 expected=$3 line count=0
  while IFS= read -r line; do
    [[ "$line" =~ ^[0-9a-f]{64}$ ]] || fail "$label"
    count=$((count + 1))
  done <"$file"
  [[ "$count" == "$expected" ]] || fail "$label"
}
canonicalize() {
  local label input filter state output
  label=$1
  input=$2
  filter=$3
  state=${4:-PRESENT}
  output="$INVENTORY_ROOT/canonical-${label}.json"
  jq -S "$filter" "$input" >"$output" 2>"$INVENTORY_ROOT/canonical-${label}.err" || fail CANONICAL
  json_ok "$output"
  local count
  uint_capture CANONICAL_COUNT count 'if type == "array" then length else 1 end' "$output"
  manifest_add "$label" "$output" "$count" "$state"
}
run_json() {
  local label=$1 out=$2; shift 2
  if ! "$@" --format=json >"$out" 2>"$INVENTORY_ROOT/${label}.err"; then fail "$label"; fi
  json_ok "$out"
  chmod 600 "$out" "$INVENTORY_ROOT/${label}.err"
}
merge_regional_arrays() {
  local label=$1 central=$2 east=$3 output=$4
  jq -e 'type == "array"' "$central" >/dev/null 2>&1 || fail "${label}_CENTRAL_SCHEMA"
  jq -e 'type == "array"' "$east" >/dev/null 2>&1 || fail "${label}_EAST_SCHEMA"
  jq -s 'add | sort_by((.metadata.labels."cloud.googleapis.com/location" // .region // ""),(.metadata.name // .name // ""))' "$central" "$east" >"$output" 2>"$INVENTORY_ROOT/${label}-merge.err" || fail "${label}_MERGE"
  json_ok "$output"
  jq -e 'all(.[]; (((.metadata.name // .name // "") | length) > 0) and (((.metadata.labels."cloud.googleapis.com/location" // .region // "") | length) > 0))' "$output" >/dev/null || fail "${label}_MERGED_SCHEMA"
  jq -e 'group_by([(.metadata.labels."cloud.googleapis.com/location" // .region // ""),(.metadata.name // .name // "")]) | all(.[]; length == 1)' "$output" >/dev/null || fail "${label}_DUPLICATE"
}

p7_selftest_value() {
  local label=$1 variable=$2 filter=$3 fixture=$4 value
  value="$(jq -cn --argjson fixture "$fixture" --arg name "$5" --arg sa "$P7_SA" --arg service "$6" --arg revision "$7" '$fixture | '"$filter")" || fail "${label}_PROCESS"
  printf -v "$variable" '%s' "$value"
}
p7_selftest_error() {
  local label=$1 filter=$2 fixture=$3
  if jq -cen --argjson fixture "$fixture" --arg name "$4" --arg sa "$P7_SA" --arg service "$5" --arg revision "$6" '$fixture | '"$filter" >/dev/null; then fail "$label"; fi
}
p7_processor_self_test() {
  local function_name='projects/pal-safety-hub-staging/locations/us-central1/functions/assignUserRoleV1'
  local service='assignuserrolev1' revision='assignuserrolev1-00004-qec' actual
  local good_function='{"name":"projects/pal-safety-hub-staging/locations/us-central1/functions/assignUserRoleV1","state":"ACTIVE","buildConfig":{"runtime":"nodejs22"},"labels":{"deployment-codebase":"account-admin-v1"},"serviceConfig":{"serviceAccountEmail":"pal-staging-account-admin@pal-safety-hub-staging.iam.gserviceaccount.com"}}'
  local good_run='{"metadata":{"name":"assignuserrolev1"},"status":{"latestReadyRevisionName":"assignuserrolev1-00004-qec","traffic":[{"revisionName":"assignuserrolev1-00004-qec","percent":100}]}}'
  p7_selftest_value P7_SELFTEST_FUNCTION_LIST_SUCCESS actual "$P7_FUNCTION_LIST_FILTER" '[{"name":"projects/pal-safety-hub-staging/locations/us-central1/functions/assignUserRoleV1"}]' "$function_name" "$service" "$revision"; [[ "$actual" == 1 ]] || fail P7_SELFTEST_FUNCTION_LIST_SUCCESS_EXPECT
  p7_selftest_value P7_SELFTEST_FUNCTION_LIST_DUPLICATE actual "$P7_FUNCTION_LIST_FILTER" '[{"name":"projects/pal-safety-hub-staging/locations/us-central1/functions/assignUserRoleV1"},{"name":"projects/pal-safety-hub-staging/locations/us-central1/functions/assignUserRoleV1"}]' "$function_name" "$service" "$revision"; [[ "$actual" == 2 ]] || fail P7_SELFTEST_FUNCTION_LIST_DUPLICATE_EXPECT
  p7_selftest_value P7_SELFTEST_FUNCTION_LIST_CASE actual "$P7_FUNCTION_LIST_FILTER" '[{"name":"projects/pal-safety-hub-staging/locations/us-central1/functions/assignuserrolev1"}]' "$function_name" "$service" "$revision"; [[ "$actual" == 0 ]] || fail P7_SELFTEST_FUNCTION_LIST_CASE_EXPECT
  p7_selftest_error P7_SELFTEST_FUNCTION_LIST_SCHEMA "$P7_FUNCTION_LIST_FILTER" '{}' "$function_name" "$service" "$revision"
  p7_selftest_value P7_SELFTEST_FUNCTION_DESCRIBE_SUCCESS actual "$P7_FUNCTION_DESCRIBE_FILTER" "$good_function" "$function_name" "$service" "$revision"; [[ "$actual" == true ]] || fail P7_SELFTEST_FUNCTION_DESCRIBE_SUCCESS_EXPECT
  p7_selftest_value P7_SELFTEST_FUNCTION_DESCRIBE_CASE actual "$P7_FUNCTION_DESCRIBE_FILTER" "${good_function/assignUserRoleV1/assignuserrolev1}" "$function_name" "$service" "$revision"; [[ "$actual" == false ]] || fail P7_SELFTEST_FUNCTION_DESCRIBE_CASE_EXPECT
  p7_selftest_error P7_SELFTEST_FUNCTION_DESCRIBE_SCHEMA "$P7_FUNCTION_DESCRIBE_FILTER" '{"name":7}' "$function_name" "$service" "$revision"
  p7_selftest_value P7_SELFTEST_RUN_SUCCESS actual "$P7_RUN_SERVICE_FILTER" "$good_run" "$function_name" "$service" "$revision"; [[ "$actual" == true ]] || fail P7_SELFTEST_RUN_SUCCESS_EXPECT
  p7_selftest_value P7_SELFTEST_RUN_ZERO_HISTORY actual "$P7_RUN_SERVICE_FILTER" '{"metadata":{"name":"assignuserrolev1"},"status":{"latestReadyRevisionName":"assignuserrolev1-00004-qec","traffic":[{"revisionName":"assignuserrolev1-00004-qec","percent":100},{"revisionName":"historical","percent":0}]}}' "$function_name" "$service" "$revision"; [[ "$actual" == true ]] || fail P7_SELFTEST_RUN_ZERO_HISTORY_EXPECT
  p7_selftest_value P7_SELFTEST_RUN_SERVICE actual "$P7_RUN_SERVICE_FILTER" "${good_run/assignuserrolev1\"/wrong-service\"}" "$function_name" "$service" "$revision"; [[ "$actual" == false ]] || fail P7_SELFTEST_RUN_SERVICE_EXPECT
  p7_selftest_value P7_SELFTEST_RUN_REVISION actual "$P7_RUN_SERVICE_FILTER" "${good_run/assignuserrolev1-00004-qec/wrong-revision}" "$function_name" "$service" "$revision"; [[ "$actual" == false ]] || fail P7_SELFTEST_RUN_REVISION_EXPECT
  p7_selftest_value P7_SELFTEST_RUN_DUPLICATE_100 actual "$P7_RUN_SERVICE_FILTER" '{"metadata":{"name":"assignuserrolev1"},"status":{"latestReadyRevisionName":"assignuserrolev1-00004-qec","traffic":[{"revisionName":"assignuserrolev1-00004-qec","percent":100},{"revisionName":"assignuserrolev1-00004-qec","percent":100}]}}' "$function_name" "$service" "$revision"; [[ "$actual" == false ]] || fail P7_SELFTEST_RUN_DUPLICATE_100_EXPECT
  p7_selftest_value P7_SELFTEST_RUN_MULTI_TRAFFIC actual "$P7_RUN_SERVICE_FILTER" '{"metadata":{"name":"assignuserrolev1"},"status":{"latestReadyRevisionName":"assignuserrolev1-00004-qec","traffic":[{"revisionName":"assignuserrolev1-00004-qec","percent":100},{"revisionName":"other","percent":1}]}}' "$function_name" "$service" "$revision"; [[ "$actual" == false ]] || fail P7_SELFTEST_RUN_MULTI_TRAFFIC_EXPECT
  p7_selftest_error P7_SELFTEST_RUN_PERCENT_STRING "$P7_RUN_SERVICE_FILTER" '{"metadata":{"name":"assignuserrolev1"},"status":{"latestReadyRevisionName":"assignuserrolev1-00004-qec","traffic":[{"revisionName":"assignuserrolev1-00004-qec","percent":"100"}]}}' "$function_name" "$service" "$revision"
  p7_selftest_error P7_SELFTEST_RUN_PERCENT_NULL "$P7_RUN_SERVICE_FILTER" '{"metadata":{"name":"assignuserrolev1"},"status":{"latestReadyRevisionName":"assignuserrolev1-00004-qec","traffic":[{"revisionName":"assignuserrolev1-00004-qec","percent":null}]}}' "$function_name" "$service" "$revision"
  p7_selftest_error P7_SELFTEST_RUN_PERCENT_NEGATIVE "$P7_RUN_SERVICE_FILTER" '{"metadata":{"name":"assignuserrolev1"},"status":{"latestReadyRevisionName":"assignuserrolev1-00004-qec","traffic":[{"revisionName":"assignuserrolev1-00004-qec","percent":-1}]}}' "$function_name" "$service" "$revision"
  p7_selftest_error P7_SELFTEST_RUN_PERCENT_RANGE "$P7_RUN_SERVICE_FILTER" '{"metadata":{"name":"assignuserrolev1"},"status":{"latestReadyRevisionName":"assignuserrolev1-00004-qec","traffic":[{"revisionName":"assignuserrolev1-00004-qec","percent":101}]}}' "$function_name" "$service" "$revision"
  p7_selftest_error P7_SELFTEST_RUN_REVISION_NAME "$P7_RUN_SERVICE_FILTER" '{"metadata":{"name":"assignuserrolev1"},"status":{"latestReadyRevisionName":"assignuserrolev1-00004-qec","traffic":[{"percent":100}]}}' "$function_name" "$service" "$revision"
  p7_selftest_error P7_SELFTEST_RUN_TRAFFIC_ARRAY "$P7_RUN_SERVICE_FILTER" '{"metadata":{"name":"assignuserrolev1"},"status":{"latestReadyRevisionName":"assignuserrolev1-00004-qec","traffic":"bad"}}' "$function_name" "$service" "$revision"
  p7_selftest_error P7_SELFTEST_RUN_STATUS_OBJECT "$P7_RUN_SERVICE_FILTER" '{"metadata":{"name":"assignuserrolev1"}}' "$function_name" "$service" "$revision"
  p7_selftest_value P7_SELFTEST_REVISION_SUCCESS actual "$P7_REVISION_LIST_FILTER" '[{"metadata":{"name":"assignuserrolev1-00004-qec"}}]' "$revision" "$service" "$revision"; [[ "$actual" == 1 ]] || fail P7_SELFTEST_REVISION_SUCCESS_EXPECT
  p7_selftest_value P7_SELFTEST_REVISION_DUPLICATE actual "$P7_REVISION_LIST_FILTER" '[{"metadata":{"name":"assignuserrolev1-00004-qec"}},{"metadata":{"name":"assignuserrolev1-00004-qec"}}]' "$revision" "$service" "$revision"; [[ "$actual" == 2 ]] || fail P7_SELFTEST_REVISION_DUPLICATE_EXPECT
  p7_selftest_value P7_SELFTEST_REVISION_CASE actual "$P7_REVISION_LIST_FILTER" '[{"metadata":{"name":"ASSIGNUSERROLEV1-00004-QEC"}}]' "$revision" "$service" "$revision"; [[ "$actual" == 0 ]] || fail P7_SELFTEST_REVISION_CASE_EXPECT
  p7_selftest_error P7_SELFTEST_REVISION_SCHEMA "$P7_REVISION_LIST_FILTER" '[{"metadata":{"name":7}}]' "$revision" "$service" "$revision"
  p7_selftest_value P6_SELFTEST_SPLIT_SUCCESS actual "$P6_LATEST_READY_FILTER" '{"status":{"latestReadyRevisionName":"pal-staging-malware-scanner-00015-qvl","traffic":[{"revisionName":"pal-staging-malware-scanner-00010-p6g","percent":100}]}}' x x x; [[ "$actual" == true ]] || fail P6_SELFTEST_SPLIT_SUCCESS_EXPECT
  p7_selftest_value P6_SELFTEST_TRAFFIC_SUCCESS actual "$P6_SERVING_TRAFFIC_FILTER" '{"status":{"latestReadyRevisionName":"pal-staging-malware-scanner-00015-qvl","traffic":[{"revisionName":"pal-staging-malware-scanner-00010-p6g","percent":100}]}}' x x x; [[ "$actual" == true ]] || fail P6_SELFTEST_TRAFFIC_SUCCESS_EXPECT
  p7_selftest_value P6_SELFTEST_LATEST_WRONG actual "$P6_LATEST_READY_FILTER" '{"status":{"latestReadyRevisionName":"pal-staging-malware-scanner-00010-p6g"}}' x x x; [[ "$actual" == false ]] || fail P6_SELFTEST_LATEST_WRONG_EXPECT
  p7_selftest_value P6_SELFTEST_TRAFFIC_WRONG_REVISION actual "$P6_SERVING_TRAFFIC_FILTER" '{"status":{"traffic":[{"revisionName":"pal-staging-malware-scanner-00015-qvl","percent":100}]}}' x x x; [[ "$actual" == false ]] || fail P6_SELFTEST_TRAFFIC_WRONG_REVISION_EXPECT
  p7_selftest_error P6_SELFTEST_TRAFFIC_MULTIPLE "$P6_SERVING_TRAFFIC_FILTER" '{"status":{"traffic":[{"revisionName":"pal-staging-malware-scanner-00010-p6g","percent":100},{"revisionName":"other","percent":0}]}}' x x x
  p7_selftest_error P6_SELFTEST_TRAFFIC_DUPLICATE "$P6_SERVING_TRAFFIC_FILTER" '{"status":{"traffic":[{"revisionName":"pal-staging-malware-scanner-00010-p6g","percent":100},{"revisionName":"pal-staging-malware-scanner-00010-p6g","percent":100}]}}' x x x
  p7_selftest_error P6_SELFTEST_TRAFFIC_STRING "$P6_SERVING_TRAFFIC_FILTER" '{"status":{"traffic":[{"revisionName":"pal-staging-malware-scanner-00010-p6g","percent":"100"}]}}' x x x
  p7_selftest_error P6_SELFTEST_TRAFFIC_NULL "$P6_SERVING_TRAFFIC_FILTER" '{"status":{"traffic":[{"revisionName":"pal-staging-malware-scanner-00010-p6g","percent":null}]}}' x x x
  p7_selftest_value P6_SELFTEST_TRAFFIC_RANGE actual "$P6_SERVING_TRAFFIC_FILTER" '{"status":{"traffic":[{"revisionName":"pal-staging-malware-scanner-00010-p6g","percent":101}]}}' x x x; [[ "$actual" == false ]] || fail P6_SELFTEST_TRAFFIC_RANGE_EXPECT
  p7_selftest_error P6_SELFTEST_TRAFFIC_FRACTION "$P6_SERVING_TRAFFIC_FILTER" '{"status":{"traffic":[{"revisionName":"pal-staging-malware-scanner-00010-p6g","percent":99.5}]}}' x x x
  p7_selftest_error P6_SELFTEST_MISSING_STATUS "$P6_LATEST_READY_FILTER" '{}' x x x
  p7_selftest_error P6_SELFTEST_MALFORMED_TRAFFIC "$P6_SERVING_TRAFFIC_FILTER" '{"status":{"traffic":{}}}' x x x
  printf '%s\n' 'P7_PROCESSOR_SELF_TEST_PASS'
}

run_p7_processor_gate() {
  local output rc
  rc=0
  if output="$(p7_processor_self_test)"; then
    rc=0
  else
    rc=$?
  fi
  if [[ $rc -eq 0 && "$output" == P7_PROCESSOR_SELF_TEST_PASS ]]; then
    printf '%s\n' "$output"
    return 0
  fi
  if [[ $rc -eq 1 && "$output" =~ ^INVENTORY_FAIL_P7_SELFTEST_[A-Z0-9_]+$ ]]; then
    printf '%s\n' "$output"
    return 1
  fi
  printf '%s\n' 'INVENTORY_FAIL_P7_SELFTEST_RESULT'
  return 1
}

eventarc_gate_rc=0
eventarc_gate=$(p6_eventarc_self_test) || eventarc_gate_rc=$?
[[ "$eventarc_gate:$eventarc_gate_rc" == P6_EVENTARC_SELF_TEST_PASS:0 ]] || fail P6_EVENTARC_SELF_TEST
scheduler_gate_rc=0
scheduler_gate=$(p6_scheduler_self_test) || scheduler_gate_rc=$?
[[ "$scheduler_gate:$scheduler_gate_rc" == P6_CVD_SCHEDULER_SELF_TEST_PASS:0 ]] || fail P6_CVD_SCHEDULER_SELF_TEST
if ! run_p7_processor_gate; then exit 1; fi
diagnostic_event P7_SELF_TEST_PASS || fail INTERNAL_DIAGNOSTIC
diagnostic_state=1

[[ "$INVENTORY_MODE" != self-test-only ]] || exit 0

[[ ! -e "$INVENTORY_ROOT" && ! -L "$INVENTORY_ROOT" ]] || fail ROOT_PRESENT
mkdir -m 700 -- "$INVENTORY_ROOT"
created_root=1
[[ "$(realpath -e -- "$INVENTORY_ROOT")" == "$INVENTORY_ROOT" ]] || fail ROOT_RESOLUTION
[[ "$(stat -c %u -- "$INVENTORY_ROOT")" == "$(id -u)" ]] || fail ROOT_OWNER

active_account="$(gcloud auth list --filter='status:ACTIVE' --format='value(account)' 2>"$INVENTORY_ROOT/account.err")" || fail ACCOUNT
[[ "$active_account" == "$EXPECTED_ACCOUNT" ]] || fail ACCOUNT
active_project="$(gcloud config get-value project 2>"$INVENTORY_ROOT/project.err")" || fail PROJECT
[[ "$active_project" == "$STAGING_PROJECT" ]] || fail PROJECT
gcloud projects describe "$STAGING_PROJECT" --format='value(projectId)' >"$INVENTORY_ROOT/project.txt" 2>"$INVENTORY_ROOT/project-describe.err" || fail PROJECT
[[ "$(<"$INVENTORY_ROOT/project.txt")" == "$STAGING_PROJECT" ]] || fail PROJECT
printf '%s\n' 'SESSION_PROJECT_PASS'
diagnostic_event SESSION_PASS || fail INTERNAL_DIAGNOSTIC
diagnostic_state=2

run_json FUNCTIONS "$INVENTORY_ROOT/functions.json" gcloud functions list --project="$STAGING_PROJECT" --regions="$REGION_CENTRAL,$REGION_EAST"
run_json RUN_SERVICES_CENTRAL "$INVENTORY_ROOT/run-services-central.json" gcloud run services list --project="$STAGING_PROJECT" --platform=managed --region="$REGION_CENTRAL"
run_json RUN_SERVICES_EAST "$INVENTORY_ROOT/run-services-east.json" gcloud run services list --project="$STAGING_PROJECT" --platform=managed --region="$REGION_EAST"
merge_regional_arrays RUN_SERVICES "$INVENTORY_ROOT/run-services-central.json" "$INVENTORY_ROOT/run-services-east.json" "$INVENTORY_ROOT/run-services.json"
run_json RUN_REVISIONS_CENTRAL "$INVENTORY_ROOT/run-revisions-central.json" gcloud run revisions list --project="$STAGING_PROJECT" --platform=managed --region="$REGION_CENTRAL"
run_json RUN_REVISIONS_EAST "$INVENTORY_ROOT/run-revisions-east.json" gcloud run revisions list --project="$STAGING_PROJECT" --platform=managed --region="$REGION_EAST"
merge_regional_arrays RUN_REVISIONS "$INVENTORY_ROOT/run-revisions-central.json" "$INVENTORY_ROOT/run-revisions-east.json" "$INVENTORY_ROOT/run-revisions.json"

for index in "${!P7_RUN_SERVICES[@]}"; do
  function_id="${P7_FUNCTION_IDS[$index]}"
  service="${P7_RUN_SERVICES[$index]}"
  run_json "P7_FUNCTION" "$INVENTORY_ROOT/function-${service}.json" gcloud functions describe "$function_id" --project="$STAGING_PROJECT" --region="$REGION_CENTRAL" --gen2
  run_json "P7_RUN" "$INVENTORY_ROOT/run-${service}.json" gcloud run services describe "$service" --project="$STAGING_PROJECT" --region="$REGION_CENTRAL"
  run_json "SERVICE_IAM" "$INVENTORY_ROOT/iam-${service}.json" gcloud run services get-iam-policy "$service" --project="$STAGING_PROJECT" --region="$REGION_CENTRAL"
done
for service in "${P6_RUN_SERVICES[@]}"; do
  run_json "P6_RUN" "$INVENTORY_ROOT/run-${service}.json" gcloud run services describe "$service" --project="$STAGING_PROJECT" --region="$REGION_EAST"
  run_json "P6_IAM" "$INVENTORY_ROOT/iam-${service}.json" gcloud run services get-iam-policy "$service" --project="$STAGING_PROJECT" --region="$REGION_EAST"
done
for job in "${P6_CVD_SCHEDULERS[@]}"; do
  run_json "P6_CVD_SCHEDULER" "$INVENTORY_ROOT/scheduler-${job}.json" gcloud scheduler jobs describe "$job" --project="$STAGING_PROJECT" --location="$REGION_EAST"
done
for trigger in "${P6_EVENTARC[@]}"; do
  run_json "P6_EVENTARC" "$INVENTORY_ROOT/eventarc-${trigger}.json" gcloud eventarc triggers describe "$trigger" --project="$STAGING_PROJECT" --location="$REGION_EAST"
done

run_json PROJECT_IAM "$INVENTORY_ROOT/project-iam.json" gcloud projects get-iam-policy "$STAGING_PROJECT"
run_json SERVICES "$INVENTORY_ROOT/apis.json" gcloud services list --project="$STAGING_PROJECT" --enabled
run_json REPOSITORIES "$INVENTORY_ROOT/repositories.json" gcloud artifacts repositories list --project="$STAGING_PROJECT" --location=all
run_json BILLING "$INVENTORY_ROOT/billing.json" gcloud billing projects describe "$STAGING_PROJECT"

run_json SA_LIST "$INVENTORY_ROOT/service-accounts.json" gcloud iam service-accounts list --project="$STAGING_PROJECT" --filter="email=$PROPOSED_SA"
processing_stage=SA_COUNT
uint_capture SA_COUNT proposed_sa_count --arg email "$PROPOSED_SA" '[.[] | select(.email == $email)] | length' "$INVENTORY_ROOT/service-accounts.json"
[[ "$proposed_sa_count" == 0 || "$proposed_sa_count" == 1 ]] || fail PROPOSED_SA_AMBIGUOUS
if [[ "$proposed_sa_count" == 1 ]]; then
  run_json SA_DESCRIBE "$INVENTORY_ROOT/proposed-sa.json" gcloud iam service-accounts describe "$PROPOSED_SA" --project="$STAGING_PROJECT"
  run_json SA_KEYS "$INVENTORY_ROOT/proposed-sa-keys.json" gcloud iam service-accounts keys list --iam-account="$PROPOSED_SA" --project="$STAGING_PROJECT" --managed-by=user
  run_json SA_IAM "$INVENTORY_ROOT/proposed-sa-iam.json" gcloud iam service-accounts get-iam-policy "$PROPOSED_SA" --project="$STAGING_PROJECT"
  printf '%s\n' 'PROPOSED_SA_PRESENT'
  diagnostic_event PROPOSED_SA_PRESENT || fail INTERNAL_DIAGNOSTIC
else
  printf '%s\n' 'PROPOSED_SA_ABSENT'
  diagnostic_event PROPOSED_SA_ABSENT || fail INTERNAL_DIAGNOSTIC
fi
diagnostic_state=3

run_json PROD_FUNCTIONS "$INVENTORY_ROOT/production-functions.json" gcloud functions list --project="$PRODUCTION_PROJECT" --regions="$REGION_CENTRAL,$REGION_EAST"
run_json PROD_RUN_CENTRAL "$INVENTORY_ROOT/production-run-central.json" gcloud run services list --project="$PRODUCTION_PROJECT" --platform=managed --region="$REGION_CENTRAL"
run_json PROD_RUN_EAST "$INVENTORY_ROOT/production-run-east.json" gcloud run services list --project="$PRODUCTION_PROJECT" --platform=managed --region="$REGION_EAST"
merge_regional_arrays PROD_RUN "$INVENTORY_ROOT/production-run-central.json" "$INVENTORY_ROOT/production-run-east.json" "$INVENTORY_ROOT/production-run.json"

canonicalize FUNCTIONS "$INVENTORY_ROOT/functions.json" 'map({name:(.name // ""),region:(.region // ""),state:(.state // ""),runtime:(.buildConfig.runtime // .runtime // ""),codebase:(.labels."deployment-codebase" // ""),serviceAccount:(.serviceConfig.serviceAccountEmail // ""),memory:(.serviceConfig.availableMemory // ""),timeout:(.serviceConfig.timeoutSeconds // 0),revision:(.serviceConfig.revision // "")}) | sort_by(.name)'
canonicalize RUN_SERVICES "$INVENTORY_ROOT/run-services.json" 'map({name:(.metadata.name // .name // ""),region:(.metadata.labels."cloud.googleapis.com/location" // .region // ""),labels:(.metadata.labels // {}),serviceAccount:(.spec.template.spec.serviceAccountName // ""),resources:(.spec.template.spec.containers[0].resources // {}),traffic:(.status.traffic // [])}) | sort_by(.name)'
canonicalize RUN_REVISIONS "$INVENTORY_ROOT/run-revisions.json" 'map({name:(.metadata.name // .name // ""),service:(.metadata.labels."serving.knative.dev/service" // ""),ready:(.status.conditions // [] | map(select(.type == "Ready") | .status)),serviceAccount:(.spec.serviceAccountName // ""),resources:(.spec.containers[0].resources // {})}) | sort_by(.name)'
canonicalize PROJECT_IAM "$INVENTORY_ROOT/project-iam.json" '{version:(.version // 1),bindings:((.bindings // []) | map({role,members:(.members // [] | sort),conditionHash:((.condition // {}) | tojson | @base64)}) | sort_by(.role,.members))}'
canonicalize APIS "$INVENTORY_ROOT/apis.json" 'map({name:(.config.name // .name // ""),state:(.state // "")}) | sort_by(.name)'
canonicalize REPOSITORIES "$INVENTORY_ROOT/repositories.json" 'map({name:(.name // ""),format:(.format // ""),mode:(.mode // ""),vulnerabilityScanning:(.vulnerabilityScanningConfig.enablementState // "")}) | sort_by(.name)'
canonicalize BILLING "$INVENTORY_ROOT/billing.json" '{billingEnabled:(.billingEnabled == true),hasBillingAccount:((.billingAccountName // "") | length > 0)}'
canonicalize SA_LIST "$INVENTORY_ROOT/service-accounts.json" 'map({email:(.email // ""),disabled:(.disabled == true)}) | sort_by(.email)'
canonicalize PROD_FUNCTIONS "$INVENTORY_ROOT/production-functions.json" 'map({name:(.name // ""),region:(.region // ""),state:(.state // ""),runtime:(.buildConfig.runtime // .runtime // ""),codebase:(.labels."deployment-codebase" // ""),revision:(.serviceConfig.revision // "")}) | sort_by(.name)'
canonicalize PROD_RUN "$INVENTORY_ROOT/production-run.json" 'map({name:(.metadata.name // .name // ""),region:(.metadata.labels."cloud.googleapis.com/location" // .region // ""),labels:(.metadata.labels // {}),traffic:(.status.traffic // [])}) | sort_by(.name)'

for service in "${P7_RUN_SERVICES[@]}"; do
  canonicalize "P7_FUNCTION_${service^^}" "$INVENTORY_ROOT/function-${service}.json" '{name:(.name // ""),state:(.state // ""),runtime:(.buildConfig.runtime // .runtime // ""),codebase:(.labels."deployment-codebase" // .labels."firebase-functions-codebase" // .labels.codebase // ""),serviceAccount:(.serviceConfig.serviceAccountEmail // "")}'
  canonicalize "P7_RUN_${service^^}" "$INVENTORY_ROOT/run-${service}.json" '{name:(.metadata.name // .name // ""),latestReadyRevision:(.status.latestReadyRevisionName // ""),traffic:(.status.traffic // [])}'
  canonicalize "P7_IAM_${service^^}" "$INVENTORY_ROOT/iam-${service}.json" '{version:(.version // 1),bindings:((.bindings // []) | map({role,members:(.members // [] | sort),conditionHash:((.condition // {}) | tojson | @base64)}) | sort_by(.role,.members))}'
done
for service in "${P6_RUN_SERVICES[@]}"; do
  canonicalize P6_RUN "$INVENTORY_ROOT/run-${service}.json" '{name:(.metadata.name // .name // ""),latestReadyRevision:(.status.latestReadyRevisionName // ""),traffic:(.status.traffic // []),serviceAccount:(.spec.template.spec.serviceAccountName // ""),resources:(.spec.template.spec.containers[0].resources // {})}'
  canonicalize P6_IAM "$INVENTORY_ROOT/iam-${service}.json" '{version:(.version // 1),bindings:((.bindings // []) | map({role,members:(.members // [] | sort),conditionHash:((.condition // {}) | tojson | @base64)}) | sort_by(.role,.members))}'
done
canonicalize P6_CVD_SCHEDULER "$INVENTORY_ROOT/scheduler-pal-staging-cvd-update.json" '{name:(.name // ""),state:(.state // ""),schedule:(.schedule // ""),timeZone:(.timeZone // ""),targetUri:(.httpTarget.uri // ""),httpMethod:(.httpTarget.httpMethod // ""),targetServiceAccount:(.httpTarget.oauthToken.serviceAccountEmail // ""),oauthScope:(.httpTarget.oauthToken.scope // ""),oidcPresent:(.httpTarget | has("oidcToken")),bodyPresent:(.httpTarget | has("body"))}'

if [[ "$proposed_sa_count" == 1 ]]; then
  canonicalize PROPOSED_SA "$INVENTORY_ROOT/proposed-sa.json" '{email:(.email // ""),disabled:(.disabled == true),oauth2ClientIdPresent:((.oauth2ClientId // "") | length > 0)}'
  canonicalize PROPOSED_SA_KEYS "$INVENTORY_ROOT/proposed-sa-keys.json" 'map({name:(.name // ""),keyType:(.keyType // ""),keyAlgorithm:(.keyAlgorithm // "")}) | sort_by(.name)'
  canonicalize PROPOSED_SA_IAM "$INVENTORY_ROOT/proposed-sa-iam.json" '{version:(.version // 1),bindings:((.bindings // []) | map({role,members:(.members // [] | sort),conditionHash:((.condition // {}) | tojson | @base64)}) | sort_by(.role,.members))}'
fi

p8_staging_count=0
p8_production_count=0
processing_stage=P8_COUNTS
diagnostic_event STAGE_P8_COUNTS || fail INTERNAL_DIAGNOSTIC
for service in "${P8_SERVICES[@]}"; do
  uint_capture P8_COUNTS sf --arg n "$service" '[.[] | select(((.name // .metadata.name // "") | ascii_downcase) == ($n | ascii_downcase))] | length' "$INVENTORY_ROOT/functions.json"
  uint_capture P8_COUNTS sr --arg n "$service" '[.[] | select(((.metadata.name // .name // "") | ascii_downcase) == ($n | ascii_downcase))] | length' "$INVENTORY_ROOT/run-services.json"
  uint_capture P8_COUNTS pf --arg n "$service" '[.[] | select(((.name // .metadata.name // "") | ascii_downcase) == ($n | ascii_downcase))] | length' "$INVENTORY_ROOT/production-functions.json"
  uint_capture P8_COUNTS pr --arg n "$service" '[.[] | select(((.metadata.name // .name // "") | ascii_downcase) == ($n | ascii_downcase))] | length' "$INVENTORY_ROOT/production-run.json"
  p8_staging_count=$((p8_staging_count + sf + sr))
  p8_production_count=$((p8_production_count + pf + pr))
done
[[ $p8_staging_count -eq 0 ]] || fail P8_STAGING_NONZERO
[[ $p8_production_count -eq 0 ]] || fail P8_PRODUCTION_NONZERO

p7_observed_count=0
processing_stage=P7_BINDING
diagnostic_event STAGE_P7_BINDING || fail INTERNAL_DIAGNOSTIC
for index in "${!P7_RUN_SERVICES[@]}"; do
  function_id="${P7_FUNCTION_IDS[$index]}"
  service="${P7_RUN_SERVICES[$index]}"
  revision="${P7_REVISIONS[$index]}"
  function_name="projects/${STAGING_PROJECT}/locations/${REGION_CENTRAL}/functions/${function_id}"
  uint_capture P7_FUNCTION_LIST_PROCESS found --arg name "$function_name" "$P7_FUNCTION_LIST_FILTER" "$INVENTORY_ROOT/functions.json"
  [[ "$found" == 1 ]] || fail P7_SERVICE_DRIFT
  jq_capture P7_FUNCTION_DESCRIBE_PROCESS p7_function_ok --arg name "$function_name" --arg sa "$P7_SA" "$P7_FUNCTION_DESCRIBE_FILTER" "$INVENTORY_ROOT/function-${service}.json"
  [[ "$p7_function_ok" == true ]] || fail P7_FUNCTION_DRIFT
  jq_capture P7_RUN_SERVICE_PROCESS p7_run_ok --arg service "$service" --arg revision "$revision" "$P7_RUN_SERVICE_FILTER" "$INVENTORY_ROOT/run-${service}.json"
  [[ "$p7_run_ok" == true ]] || fail P7_ACTIVE_BINDING_DRIFT
  p7_observed_count=$((p7_observed_count + found))
done
[[ "$p7_observed_count" == 4 ]] || fail P7_SERVICE_DRIFT
p7_revision_count=0
for revision in "${P7_REVISIONS[@]}"; do
  uint_capture P7_REVISION_LIST_PROCESS found --arg name "$revision" "$P7_REVISION_LIST_FILTER" "$INVENTORY_ROOT/run-revisions.json"
  [[ "$found" == 1 ]] || fail P7_REVISION_DRIFT
  p7_revision_count=$((p7_revision_count + found))
done

processing_stage=P6_SCANNER_REVISION
diagnostic_event STAGE_P6_SCANNER_REVISION || fail INTERNAL_DIAGNOSTIC
jq_capture P6_BINDING p6_revision "$P6_LATEST_READY_FILTER" "$INVENTORY_ROOT/run-pal-staging-malware-scanner.json"
[[ "$p6_revision" == true ]] || fail P6_REVISION_DRIFT
processing_stage=P6_SCANNER_TRAFFIC
diagnostic_event STAGE_P6_SCANNER_TRAFFIC || fail INTERNAL_DIAGNOSTIC
jq_capture P6_BINDING p6_traffic_ok "$P6_SERVING_TRAFFIC_FILTER" "$INVENTORY_ROOT/run-pal-staging-malware-scanner.json"
[[ "$p6_traffic_ok" == true ]] || fail P6_TRAFFIC_DRIFT
processing_stage=P6_CVD_SCHEDULER
diagnostic_event STAGE_P6_CVD_SCHEDULER || fail INTERNAL_DIAGNOSTIC
scheduler_rc=0
scheduler_result=$(p6_scheduler_classify <"$INVENTORY_ROOT/scheduler-pal-staging-cvd-update.json") || scheduler_rc=$?
case "$scheduler_result:$scheduler_rc" in
  P6_CVD_SCHEDULER_PASS:0) ;;
  P6_CVD_SCHEDULER_DRIFT:1) fail P6_CVD_SCHEDULER_DRIFT ;;
  *) fail P6_CVD_SCHEDULER_PROCESS ;;
esac
processing_stage=P6_EVENTARC
diagnostic_event STAGE_P6_EVENTARC || fail INTERNAL_DIAGNOSTIC
eventarc_rc=0
eventarc_result=$(p6_eventarc_classify <"$INVENTORY_ROOT/eventarc-pal-staging-malware-scan.json") || eventarc_rc=$?
case "$eventarc_result:$eventarc_rc" in
  P6_EVENTARC_PASS:0) ;;
  P6_EVENTARC_DRIFT:1) fail P6_EVENTARC_DRIFT ;;
  *) fail P6_EVENTARC_PROCESS ;;
esac

canonicalize P6_EVENTARC "$INVENTORY_ROOT/eventarc-pal-staging-malware-scan.json" '{name:(.name // ""),destinationService:(.destination.cloudRun.service // ""),destinationRegion:(.destination.cloudRun.region // ""),eventFilters:(.eventFilters | sort_by(.attribute)),serviceAccount:(.serviceAccount // ""),destinationPathPresent:(.destination.cloudRun|has("path")),eventDataContentType:(.eventDataContentType // "")}'

required_api_count=0
processing_stage=API_CHECKS
diagnostic_event STAGE_API_CHECKS || fail INTERNAL_DIAGNOSTIC
for api in cloudfunctions.googleapis.com run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com eventarc.googleapis.com pubsub.googleapis.com logging.googleapis.com firestore.googleapis.com storage.googleapis.com identitytoolkit.googleapis.com iamcredentials.googleapis.com; do
  uint_capture API_CHECKS enabled --arg api "$api" '[.[] | select((.config.name // .name // "") == $api and .state == "ENABLED")] | length' "$INVENTORY_ROOT/apis.json"
  [[ "$enabled" == 1 ]] || fail REQUIRED_API_DRIFT
  required_api_count=$((required_api_count + enabled))
done

processing_stage=IAM_COUNTS
diagnostic_event STAGE_IAM_COUNTS || fail INTERNAL_DIAGNOSTIC
uint_capture IAM_COUNTS project_iam_member_count '[.bindings[]?.members[]?] | length' "$INVENTORY_ROOT/project-iam.json"
p7_iam_member_count=0
for service in "${P7_RUN_SERVICES[@]}"; do uint_capture IAM_COUNTS member_count '[.bindings[]?.members[]?] | length' "$INVENTORY_ROOT/iam-${service}.json"; p7_iam_member_count=$((p7_iam_member_count + member_count)); done
uint_capture IAM_COUNTS p6_iam_member_count '[.bindings[]?.members[]?] | length' "$INVENTORY_ROOT/iam-pal-staging-malware-scanner.json"
proposed_sa_key_count=0
proposed_sa_iam_member_count=0
if [[ "$proposed_sa_count" == 1 ]]; then
  uint_capture IAM_COUNTS proposed_sa_key_count 'length' "$INVENTORY_ROOT/proposed-sa-keys.json"
  uint_capture IAM_COUNTS proposed_sa_iam_member_count '[.bindings[]?.members[]?] | length' "$INVENTORY_ROOT/proposed-sa-iam.json"
fi
human_member="user:$EXPECTED_ACCOUNT"
uint_capture IAM_COUNTS deployer_actas_count --arg member "$human_member" '[.bindings[]? | select(.role == "roles/iam.serviceAccountUser") | .members[]? | select(. == $member)] | length' "$INVENTORY_ROOT/project-iam.json"
uint_capture IAM_COUNTS deployer_token_creator_count --arg member "$human_member" '[.bindings[]? | select(.role == "roles/iam.serviceAccountTokenCreator") | .members[]? | select(. == $member)] | length' "$INVENTORY_ROOT/project-iam.json"
uint_capture IAM_COUNTS proposed_sa_project_role_count --arg member "serviceAccount:$PROPOSED_SA" '[.bindings[]?.members[]? | select(. == $member)] | length' "$INVENTORY_ROOT/project-iam.json"

printf '%s\n' APIS BILLING FUNCTIONS P6_EVENTARC P6_IAM P6_RUN P6_CVD_SCHEDULER PROJECT_IAM PROD_FUNCTIONS PROD_RUN REPOSITORIES RUN_REVISIONS RUN_SERVICES SA_LIST >"$INVENTORY_ROOT/expected-labels.unsorted"
processing_stage=MANIFEST
diagnostic_event STAGE_MANIFEST || fail INTERNAL_DIAGNOSTIC
for service in "${P7_RUN_SERVICES[@]}"; do
  printf '%s\n' "P7_FUNCTION_${service^^}" "P7_RUN_${service^^}" "P7_IAM_${service^^}" >>"$INVENTORY_ROOT/expected-labels.unsorted"
done
if [[ "$proposed_sa_count" == 1 ]]; then printf '%s\n' PROPOSED_SA PROPOSED_SA_KEYS PROPOSED_SA_IAM >>"$INVENTORY_ROOT/expected-labels.unsorted"; fi
LC_ALL=C sort "$INVENTORY_ROOT/expected-labels.unsorted" >"$INVENTORY_ROOT/expected-labels.txt" || fail MANIFEST_SORT
LC_ALL=C sort -t'|' -k1,1 "$INVENTORY_ROOT/manifest.unsorted" >"$INVENTORY_ROOT/manifest.txt" || fail MANIFEST_SORT
cut -d'|' -f1 "$INVENTORY_ROOT/manifest.txt" >"$INVENTORY_ROOT/manifest-labels.txt" || fail MANIFEST_CUT
cmp -s "$INVENTORY_ROOT/expected-labels.txt" "$INVENTORY_ROOT/manifest-labels.txt" || fail MANIFEST_LABEL_SET
if ! { for service in "${P7_RUN_SERVICES[@]}"; do hash_file "$INVENTORY_ROOT/canonical-P7_IAM_${service^^}.json"; done | LC_ALL=C sort >"$INVENTORY_ROOT/p7-iam-hashes.txt"; }; then fail P7_IAM_AGGREGATE; fi
validate_hash_lines P7_IAM_AGGREGATE "$INVENTORY_ROOT/p7-iam-hashes.txt" 4
if ! { for service in "${P7_RUN_SERVICES[@]}"; do hash_file "$INVENTORY_ROOT/canonical-P7_FUNCTION_${service^^}.json"; hash_file "$INVENTORY_ROOT/canonical-P7_RUN_${service^^}.json"; done | LC_ALL=C sort >"$INVENTORY_ROOT/p7-active-binding-hashes.txt"; }; then fail P7_BINDING_AGGREGATE; fi
validate_hash_lines P7_BINDING_AGGREGATE "$INVENTORY_ROOT/p7-active-binding-hashes.txt" 8
manifest_entries="$(wc -l <"$INVENTORY_ROOT/manifest.txt")" || fail MANIFEST_COUNT
manifest_entries="${manifest_entries//[[:space:]]/}"
[[ "$manifest_entries" =~ ^[0-9]+$ ]] || fail MANIFEST_COUNT
hash_capture MANIFEST_HASH manifest_sha "$INVENTORY_ROOT/manifest.txt"
hash_capture FINAL_HASH staging_functions_sha "$INVENTORY_ROOT/canonical-FUNCTIONS.json"
hash_capture FINAL_HASH staging_run_services_sha "$INVENTORY_ROOT/canonical-RUN_SERVICES.json"
hash_capture FINAL_HASH staging_run_revisions_sha "$INVENTORY_ROOT/canonical-RUN_REVISIONS.json"
hash_capture FINAL_HASH production_functions_sha "$INVENTORY_ROOT/canonical-PROD_FUNCTIONS.json"
hash_capture FINAL_HASH production_run_sha "$INVENTORY_ROOT/canonical-PROD_RUN.json"
hash_capture FINAL_HASH p7_binding_sha "$INVENTORY_ROOT/p7-active-binding-hashes.txt"
hash_capture FINAL_HASH project_iam_sha "$INVENTORY_ROOT/canonical-PROJECT_IAM.json"
hash_capture FINAL_HASH p7_iam_sha "$INVENTORY_ROOT/p7-iam-hashes.txt"
hash_capture FINAL_HASH p6_iam_sha "$INVENTORY_ROOT/canonical-P6_IAM.json"
hash_capture FINAL_HASH repository_sha "$INVENTORY_ROOT/canonical-REPOSITORIES.json"
hash_capture FINAL_HASH api_sha "$INVENTORY_ROOT/canonical-APIS.json"
hash_capture FINAL_HASH billing_sha "$INVENTORY_ROOT/canonical-BILLING.json"
uint_capture FINAL_OUTPUT repository_count 'length' "$INVENTORY_ROOT/repositories.json"
jq_capture FINAL_OUTPUT billing_enabled -r 'if .billingEnabled == true then "TRUE" else "FALSE" end' "$INVENTORY_ROOT/billing.json"
processing_stage=FINAL_OUTPUT
printf 'INVENTORY_MANIFEST_SHA=%s\n' "$manifest_sha"
printf 'INVENTORY_MANIFEST_ENTRIES=%d\n' "$manifest_entries"
while IFS='|' read -r label digest count state; do printf 'INVENTORY_ENTRY_%s_SHA=%s COUNT=%s STATE=%s\n' "$label" "$digest" "$count" "$state"; done <"$INVENTORY_ROOT/manifest.txt"
printf 'STAGING_FUNCTIONS_SHA=%s\n' "$staging_functions_sha"
printf 'STAGING_RUN_SERVICES_SHA=%s\n' "$staging_run_services_sha"
printf 'STAGING_RUN_REVISIONS_SHA=%s\n' "$staging_run_revisions_sha"
printf 'PRODUCTION_FUNCTIONS_SHA=%s\n' "$production_functions_sha"
printf 'PRODUCTION_RUN_SERVICES_SHA=%s\n' "$production_run_sha"
printf 'P8_STAGING_SERVICE_COUNT=%d\n' "$p8_staging_count"
printf 'P8_PRODUCTION_SERVICE_COUNT=%d\n' "$p8_production_count"
printf 'P7_OBSERVED_SERVICE_COUNT=%d\n' "$p7_observed_count"
printf 'P7_OBSERVED_REVISION_COUNT=%d\n' "$p7_revision_count"
printf 'P7_ACTIVE_BINDING_AGGREGATE_SHA=%s\n' "$p7_binding_sha"
printf '%s\n' 'P6_NAMED_RESOURCES_PRESENT'
printf '%s\n' 'P6_SCANNER_REVISION_TRAFFIC_PASS'
printf '%s\n' 'P6_CVD_SCHEDULER_ENABLED'
printf '%s\n' 'P6_EVENTARC_DESTINATION_PASS'
printf 'REQUIRED_API_ENABLED_COUNT=%d\n' "$required_api_count"
printf 'PROJECT_IAM_MEMBER_COUNT=%d\n' "$project_iam_member_count"
printf 'PROJECT_IAM_SHA=%s\n' "$project_iam_sha"
printf 'P7_SERVICE_IAM_MEMBER_COUNT=%d\n' "$p7_iam_member_count"
printf 'P7_SERVICE_IAM_AGGREGATE_SHA=%s\n' "$p7_iam_sha"
printf 'P6_SERVICE_IAM_MEMBER_COUNT=%d\n' "$p6_iam_member_count"
printf 'P6_SERVICE_IAM_SHA=%s\n' "$p6_iam_sha"
printf 'PROPOSED_SA_USER_KEY_COUNT=%d\n' "$proposed_sa_key_count"
printf 'PROPOSED_SA_IAM_MEMBER_COUNT=%d\n' "$proposed_sa_iam_member_count"
printf 'PROPOSED_SA_PROJECT_ROLE_COUNT=%d\n' "$proposed_sa_project_role_count"
printf 'DEPLOYER_PROJECT_LEVEL_ACTAS_BINDING_COUNT=%d\n' "$deployer_actas_count"
printf 'DEPLOYER_PROJECT_LEVEL_TOKEN_CREATOR_BINDING_COUNT=%d\n' "$deployer_token_creator_count"
printf 'REPOSITORY_COUNT=%d\n' "$repository_count"
printf 'REPOSITORY_STATE_SHA=%s\n' "$repository_sha"
printf 'REQUIRED_API_STATE_SHA=%s\n' "$api_sha"
printf 'BILLING_ENABLED=%s\n' "$billing_enabled"
printf 'BILLING_BINDING_SHA=%s\n' "$billing_sha"
printf '%s\n' 'COST_USAGE_INVENTORY_INCOMPLETE_NO_BILLING_REPORT'
printf '%s\n' 'RULE_SOURCE_INVENTORY_INCOMPLETE_NO_TOKEN'
printf '%s\n' 'HOSTING_BYTE_INVENTORY_INCOMPLETE_NO_FIREBASE_API'
printf '%s\n' 'AUTH_CONFIG_INVENTORY_INCOMPLETE_REQUIRES_SEPARATE_GET_BOUNDARY'
[[ "$proposed_sa_count" == 1 && "$proposed_sa_key_count" == 0 && "$proposed_sa_iam_member_count" == 0 && "$proposed_sa_project_role_count" == 1 ]] || fail RUNTIME_SA_COUNTS
jq -e --arg email "$PROPOSED_SA" '.email == $email and .disabled != true' "$INVENTORY_ROOT/proposed-sa.json" >/dev/null || fail RUNTIME_SA_IDENTITY
jq -e --arg member "serviceAccount:$PROPOSED_SA" '[.bindings[] | select(.members | index($member))] as $b | ($b | length) == 1 and $b[0].role == "roles/logging.logWriter" and ($b[0] | has("condition") | not)' "$INVENTORY_ROOT/project-iam.json" >/dev/null || fail RUNTIME_SA_ROLES
printf '%s\n' 'P8_RUNTIME_LOGGING_ONLY_PASS'
[[ "$deployer_actas_count" == 0 && "$deployer_token_creator_count" == 0 ]] || fail DEPLOYER_IAM_DRIFT
printf '%s\n' 'READONLY_INVENTORY_PASS'
diagnostic_event SOURCE_SUCCESS || fail INTERNAL_DIAGNOSTIC
