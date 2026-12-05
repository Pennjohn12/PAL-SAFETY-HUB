#!/usr/bin/env bash
# Proposed native checks, never a provider call or permission probe.
set -uo pipefail
set -C
umask 077
[[ $# == 1 && $1 == --offline-only && $PWD == /home/jvpanettiere/.pal-align-r14 ]] || exit 1
[[ ! -L $PWD && $(stat -c '%U:%a' "$PWD") == jvpanettiere:700 && ! -e offline-evidence && ! -e offline-pass.sha256 ]] || exit 1
bash -n validate.sh || exit 1
source validate.sh || exit 1
mkdir -m 700 offline-evidence || exit 1
sleep() { :; }
pal_r11_http() {
  local phase=$1 method=$2 url=$3 body=${4:-}
  REQUESTS=$((REQUESTS+1)); RESPONSE="$EVIDENCE/response-$REQUESTS.json"; HTTP=200
  case "$phase" in
    current|unchanged)
      [[ $method == GET && $url == "$API" ]] || return 1
      if [[ $CASE == changed-baseline && $phase == current || $CASE == changed-after && $phase == unchanged ]]; then
        jq '.etag="changed"' "$BASELINE" > "$RESPONSE"
      else cat "$BASELINE" > "$RESPONSE"; fi;;
    serving)
      [[ $method == GET && $url == "$API/revisions/createpublicintakeuploadv2-00005-ril" ]] || return 1
      jq --arg service "$SERVICE" '{name:($service+"/revisions/createpublicintakeuploadv2-00005-ril"),serviceAccount:"353920863212-compute@developer.gserviceaccount.com",containers:[.template.containers[0]|.image="us-central1-docker.pkg.dev/pal-safety-hub-staging/gcf-artifacts/pal--safety--hub--staging__us--central1__request_sensitive_false_positive_review_v1@sha256:000fae07d22b8cbb73ae82eee3c42eb037b04051d127e14c5bf70662775cbed9"],conditions:[{type:"Ready",state:"CONDITION_SUCCEEDED"}]}' "$BASELINE" > "$RESPONSE"
      if [[ $CASE == wrong-serving ]]; then jq '.serviceAccount="other"' "$RESPONSE" > "$EVIDENCE/wrong.json"; RESPONSE="$EVIDENCE/wrong.json"; fi;;
    validate|operation)
      if [[ $phase == validate ]]; then
        [[ $method == PATCH && $url == "$VALIDATION_URL" && $body == "$EVIDENCE/candidate.json" && $VALIDATIONS == 0 ]] || return 1
        VALIDATIONS=1
        [[ $CASE != lost-ack ]] || return 1
        # Prove exact scope/preservation from the ACTUAL jq composition.
        jq -e --slurpfile b "$BASELINE" '
          (keys|sort)==["buildConfig","etag","name","template","traffic"] and .etag==$b[0].etag and
          .traffic==[{type:"TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION",revision:"createpublicintakeuploadv2-00005-ril",percent:100}] and
          .buildConfig=={enableAutomaticUpdates:false} and .template.revision=="createpublicintakeuploadv2-align-r12" and
          .template.scaling=={minInstanceCount:0,maxInstanceCount:1} and
          .template.containers[0].image=="us-central1-docker.pkg.dev/pal-safety-hub-staging/pal-reviewed-releases/pal-p6-targeted-upload@sha256:53e96da27ebc3eccdd653ffcb08c3b0f1ad063cb89dc1ad6d515c26bf88ef5f9" and
          (.template.containers[0]|has("baseImageUri")|not) and .template.containers[0].resources.limits.memory=="512Mi" and
          .template.containers[0].env==($b[0].template.containers[0].env+[{name:"PAL_P6_UPLOAD_ACTIVATION_MODE",value:"disabled"},{name:"PAL_SENSITIVE_VAULT_RETENTION_MODE",value:"disabled"},{name:"PAL_INITIAL_SCAN_RETRY_MODE",value:"disabled"}]) and
          (.template|del(.revision,.scaling,.containers))==($b[0].template|del(.scaling,.containers)) and
          (.template.containers[0]|del(.image,.env,.baseImageUri,.resources.limits.memory))==($b[0].template.containers[0]|del(.image,.env,.baseImageUri,.resources.limits.memory))
        ' "$body" >/dev/null || return 1
      else [[ $method == GET && $url == "https://run.googleapis.com/v2/$OP" ]] || return 1; fi
      jq '{name:"projects/pal-safety-hub-staging/locations/us-central1/operations/synthetic-r11",done:true,response:.}' "$EVIDENCE/candidate.json" > "$RESPONSE"
      if [[ $CASE == pending && $phase == validate ]]; then jq '.done=false|del(.response)' "$RESPONSE" > "$EVIDENCE/pending.json"; RESPONSE="$EVIDENCE/pending.json"; fi
      if [[ $CASE == wrong-response ]]; then jq '.response.traffic=[{type:"TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST",percent:100}]' "$RESPONSE" > "$EVIDENCE/wrong.json"; RESPONSE="$EVIDENCE/wrong.json"; fi;;
    *) return 1;;
  esac
}
for CASE in happy changed-baseline wrong-serving enabled-gate duplicate-env lost-ack wrong-response pending changed-after; do
  pal_r11_init
  EVIDENCE="$ROOT/offline-evidence/$CASE"; mkdir -m 700 "$EVIDENCE" || exit 1
  BASELINE="$EVIDENCE/baseline.json"
  jq -n --arg s "$SERVICE" '{name:$s,uid:"33a5f4a6-88e8-48c4-8b44-0f99834a782f",generation:"6",etag:"synthetic-etag",reconciling:false,latestReadyRevision:($s+"/revisions/createpublicintakeuploadv2-00005-ril"),latestCreatedRevision:($s+"/revisions/createpublicintakeuploadv2-00006-csg"),traffic:[{type:"TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST",percent:100}],trafficStatuses:[{revision:"createpublicintakeuploadv2-00005-ril",percent:100}],template:{labels:{preserve:"synthetic"},annotations:{preserve:"synthetic"},serviceAccount:"pal-staging-vault-download@pal-safety-hub-staging.iam.gserviceaccount.com",timeout:"60s",maxInstanceRequestConcurrency:80,scaling:{maxInstanceCount:20},containers:[{name:"worker",image:"synthetic-old-image",baseImageUri:"synthetic-base",env:[{name:"GCLOUD_PROJECT",value:"pal-safety-hub-staging"},{name:"PRESERVE_ME",value:"synthetic-value"}],resources:{limits:{cpu:"1",memory:"256Mi"},cpuIdle:true},ports:[{containerPort:8080}],startupProbe:{tcpSocket:{port:8080}}}]}}' > "$BASELINE" || exit 1
  if [[ $CASE == enabled-gate || $CASE == duplicate-env ]]; then
    jq --arg c "$CASE" '.template.containers[0].env += (if $c=="enabled-gate" then [{name:"PAL_P6_UPLOAD_ACTIVATION_MODE",value:"enabled"}] else [{name:"PRESERVE_ME",value:"duplicate"}] end)' "$BASELINE" > "$EVIDENCE/changed-base.json" || exit 1
    BASELINE="$EVIDENCE/changed-base.json"
  fi
  RC=0; pal_r11_run 2> "$EVIDENCE/check-stderr.txt" || RC=$?
  case "$CASE" in
    happy) [[ $RC == 0 && $REQUESTS == 4 && $VALIDATIONS == 1 && $CLOSURE == SERVICE_UNCHANGED ]] || exit 1;;
    pending) [[ $RC == 0 && $REQUESTS == 5 && $VALIDATIONS == 1 && $CLOSURE == SERVICE_UNCHANGED ]] || exit 1;;
    changed-baseline) [[ $RC != 0 && $REQUESTS == 1 && $VALIDATIONS == 0 ]] || exit 1;;
    wrong-serving|enabled-gate|duplicate-env) [[ $RC != 0 && $REQUESTS == 2 && $VALIDATIONS == 0 ]] || exit 1;;
    lost-ack|wrong-response) [[ $RC != 0 && $REQUESTS == 3 && $VALIDATIONS == 1 && $CLOSURE == NOT_OBSERVED ]] || exit 1;;
    changed-after) [[ $RC != 0 && $REQUESTS == 4 && $VALIDATIONS == 1 && $CLOSURE == NOT_OBSERVED ]] || exit 1;;
  esac
  printf '%s PASS\n' "$CASE" >> "$ROOT/offline-evidence/results.txt"
done
sha256sum validate.sh candidate.jq offline.sh > offline-pass.sha256 || exit 1
printf '9 R11 native fake-transport cases passed; no credentials or network\n'
