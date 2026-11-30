#!/usr/bin/env bash
# Focused affected predicates only; no transport, credentials or deployment.
set -uo pipefail
set -C
umask 077
[[ $# == 1 && $1 == --offline-only && $PWD == /home/jvpanettiere/.pal-align-candidate-closure-r21 ]] || exit 1
[[ ! -L $PWD && $(stat -c '%U:%a' "$PWD") == jvpanettiere:700 && ! -e post-state-checks && ! -L post-state-checks ]] || exit 1
source ./release.sh || exit 1
curl() { printf 'FORBIDDEN_TRANSPORT\n' >> post-state-checks/forbidden.txt; return 97; }
gcloud() { printf 'FORBIDDEN_CREDENTIALS\n' >> post-state-checks/forbidden.txt; return 98; }
SERVICE=projects/pal-safety-hub-staging/locations/us-central1/services/createpublicintakeuploadv2
REVISION=createpublicintakeuploadv2-align-r12
OLD_REVISION=createpublicintakeuploadv2-00005-ril
mkdir -m 700 post-state-checks || exit 1
jq -n --arg s "$SERVICE" --arg c "$REVISION" --arg o "$OLD_REVISION" '{generation:"7",observedGeneration:"7",terminalCondition:{state:"CONDITION_SUCCEEDED"},latestCreatedRevision:($s+"/revisions/"+$c),latestReadyRevision:($s+"/revisions/"+$o),traffic:[{type:"TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION",revision:$o,percent:100}],trafficStatuses:[{type:"TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION",revision:$o,percent:100}]}' > post-state-checks/base.json || exit 1
COUNT=0
check_case() {
  local name=$1 expected=$2 filter=$3 rc=0
  jq "$filter" post-state-checks/base.json > "post-state-checks/$name.json" || return 1
  { pal_release_final_state_matches "post-state-checks/$name.json" && pal_release_old_traffic "post-state-checks/$name.json"; } 2> "post-state-checks/$name.stderr" || rc=$?
  if [[ $expected == allow ]]; then (( rc == 0 )) || return 1; else (( rc != 0 )) || return 1; fi
  [[ ! -e post-state-checks/forbidden.txt ]] || return 1
  jq -cn --arg name "$name" --arg expected "$expected" '{name:$name,expected:$expected,status:"PASS"}' >> post-state-checks/results.jsonl || return 1
  COUNT=$((COUNT+1))
}
check_case absent-false allow '.' || exit 1
check_case explicit-false allow '.reconciling=false' || exit 1
check_case wrong-created deny '.latestCreatedRevision=.latestReadyRevision' || exit 1
check_case candidate-serving deny '.latestReadyRevision=.latestCreatedRevision' || exit 1
check_case missing-serving deny 'del(.latestReadyRevision)' || exit 1
check_case foreign-generation deny '.generation="8"' || exit 1
check_case stale-observation deny '.observedGeneration="6"' || exit 1
check_case reconciling deny '.reconciling=true' || exit 1
check_case null-reconciling deny '.reconciling=null' || exit 1
check_case failed-service deny '.terminalCondition.state="CONDITION_FAILED"' || exit 1
check_case candidate-traffic deny '.trafficStatuses[0].revision="createpublicintakeuploadv2-align-r12"' || exit 1
check_case tagged-traffic deny '.trafficStatuses[0].tag="unexpected"' || exit 1
check_case latest-traffic deny '.traffic[0].type="TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST"' || exit 1
check_case missing-condition deny 'del(.terminalCondition)' || exit 1
[[ $COUNT == 14 && $(wc -l < post-state-checks/results.jsonl) == 14 ]] || exit 1
sha256sum release.sh post-state-offline.sh > post-state-pass.sha256 || exit 1
printf '14 affected post-state cases PASS; no provider access\n'
