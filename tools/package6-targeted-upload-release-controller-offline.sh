#!/usr/bin/env bash
# NEW controller cases only. Fake transport; real source functions and jq policy.
# No approval or execution receipt for an actual release is created by these tests.
set -uo pipefail
set -C
umask 077
[[ $# == 1 && $1 == --offline-only && $PWD == /home/jvpanettiere/.pal-align-candidate-release-r01 ]] || exit 1
[[ ! -L $PWD && $(stat -c '%U:%a' "$PWD") == jvpanettiere:700 && ! -e controller-offline && ! -L controller-offline && ! -e native-pass.sha256 && ! -L native-pass.sha256 ]] || exit 1
bash -n validate.sh && bash -n release.sh || exit 1
source ./validate.sh || exit 1
source ./release.sh || exit 1
mkdir -m 700 controller-offline || exit 1
sleep() { :; }
curl() { printf 'FORBIDDEN_TRANSPORT\n' >> "$ROOT/controller-offline/forbidden-calls.txt"; return 97; }
gcloud() { printf 'FORBIDDEN_CREDENTIALS\n' >> "$ROOT/controller-offline/forbidden-calls.txt"; return 98; }
pal_release_http() {
  local phase=$1 method=$2 url=$3 body=${4:-}
  pal_release_admit "$@" || return 1
  HTTP=200
  case "$phase" in
    baseline)
      if [[ $CASE == changed-baseline ]]; then jq '.etag="foreign"' "$BASELINE" > "$RESPONSE"; else cat "$BASELINE" > "$RESPONSE"; fi;;
    old)
      jq -n --arg name "$SERVICE/revisions/$OLD_REVISION" --arg image "$OLD_IMAGE" --arg c "$CASE" '{name:$name,serviceAccount:"353920863212-compute@developer.gserviceaccount.com",containers:[{image:(if $c=="wrong-serving-image" then "wrong-image" else $image end)}],conditions:[{type:"Ready",state:"CONDITION_SUCCEEDED"}]}' > "$RESPONSE";;
    absent)
      if [[ $CASE == existing-revision ]]; then printf '{"name":"already-present"}\n' > "$RESPONSE"; return 1; fi
      HTTP=404; printf '{"error":{"code":404,"status":"NOT_FOUND"}}\n' > "$RESPONSE";;
    apply)
      jq -e --slurpfile b "$BASELINE" '
        (keys|sort)==["buildConfig","etag","name","template","traffic"] and .etag==$b[0].etag and
        .traffic==[{type:"TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION",revision:"createpublicintakeuploadv2-00005-ril",percent:100}] and
        .buildConfig=={enableAutomaticUpdates:false} and .template.scaling=={minInstanceCount:0,maxInstanceCount:1} and
        .template.containers[0].resources.limits=={cpu:"1",memory:"512Mi"} and
        .template.containers[0].env==($b[0].template.containers[0].env+[{name:"PAL_P6_UPLOAD_ACTIVATION_MODE",value:"disabled"},{name:"PAL_SENSITIVE_VAULT_RETENTION_MODE",value:"disabled"},{name:"PAL_INITIAL_SCAN_RETRY_MODE",value:"disabled"}]) and
        (.template|del(.revision,.scaling,.containers))==($b[0].template|del(.revision,.scaling,.containers)) and
        (.template.containers[0]|del(.image,.env,.baseImageUri,.resources.limits.memory))==($b[0].template.containers[0]|del(.image,.env,.baseImageUri,.resources.limits.memory))
      ' "$body" >/dev/null || return 1
      jq --slurpfile p "$CANDIDATE" --arg s "$SERVICE" --arg rev "$SERVICE/revisions/$REVISION" '.template=$p[0].template|.traffic=$p[0].traffic|.buildConfig.enableAutomaticUpdates=false|.generation="7"|.observedGeneration="7"|.etag="new-etag"|.latestCreatedRevision=$rev|.latestReadyRevision=($s+"/revisions/createpublicintakeuploadv2-00005-ril")|.terminalCondition={state:"CONDITION_SUCCEEDED"}|.trafficStatuses=[{type:"TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION",revision:"createpublicintakeuploadv2-00005-ril",percent:100}]' "$BASELINE" > "$EVIDENCE/normal-post.json" || return 1
      FAKE_POST="$EVIDENCE/normal-post.json"
      if [[ $CASE == lost-ack-unchanged ]]; then FAKE_POST="$BASELINE"; return 1; fi
      if [[ $CASE == lost-ack-candidate ]]; then return 1; fi
      if [[ $CASE == unsafe-traffic || $CASE == restoration-error || $CASE == foreign-generation || $CASE == foreign-field ]]; then
        jq --arg c "$CASE" --arg revision "$REVISION" '.traffic=[{type:"TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST",percent:100}]|.trafficStatuses=[{revision:$revision,percent:100}]|if $c=="foreign-generation" then .generation="8" elif $c=="foreign-field" then .labels.foreign="change" else . end' "$FAKE_POST" > "$EVIDENCE/changed-post.json" || return 1
        FAKE_POST="$EVIDENCE/changed-post.json"
      elif [[ $CASE == null-parent ]]; then jq '.buildConfig=null' "$FAKE_POST" > "$EVIDENCE/changed-post.json" || return 1; FAKE_POST="$EVIDENCE/changed-post.json"; fi
      jq --arg op "$FAKE_OP" --arg c "$CASE" '{name:$op,done:(if $c=="malformed-done" then "true" elif ($c=="async" or $c=="operation404") then false else true end),response:(.+{"@type":"type.googleapis.com/google.cloud.run.v2.Service"})}' "$CANDIDATE" > "$RESPONSE";;
    operation)
      if [[ $CASE == operation404 ]]; then HTTP=404; printf '{"error":{"code":404,"status":"NOT_FOUND"}}\n' > "$RESPONSE"; return 1; fi
      jq --arg op "$FAKE_OP" '{name:$op,done:true,response:(.+{"@type":"type.googleapis.com/google.cloud.run.v2.Service"})}' "$CANDIDATE" > "$RESPONSE";;
    candidate)
      jq --arg name "$SERVICE/revisions/$REVISION" --arg c "$CASE" '.template|.name=$name|if $c=="wrong-revision-identity" then .serviceAccount="wrong-identity" else . end|.conditions=[{type:"Ready",state:(if $c=="unready-candidate" then "CONDITION_FAILED" else "CONDITION_SUCCEEDED" end)}]' "$EVIDENCE/normal-post.json" > "$RESPONSE";;
    observe)
      [[ $CASE != closure-error ]] || return 1
      cat "$FAKE_POST" > "$RESPONSE";;
    restore)
      jq -e --slurpfile s "$FAKE_POST" --arg old "$OLD_REVISION" '(keys|sort)==["etag","name","traffic"] and .etag==$s[0].etag and .name==$s[0].name and .traffic==[{type:"TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION",revision:$old,percent:100}]' "$body" >/dev/null || return 1
      [[ $CASE != restoration-error ]] || return 1
      jq --slurpfile p "$body" '.traffic=$p[0].traffic|.trafficStatuses=[{type:"TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION",revision:"createpublicintakeuploadv2-00005-ril",percent:100}]|.generation="8"|.observedGeneration="8"|.etag="restored-etag"' "$FAKE_POST" > "$EVIDENCE/restored-post.json" || return 1
      FAKE_POST="$EVIDENCE/restored-post.json"
      FAKE_OP="projects/pal-safety-hub-staging/locations/us-central1/operations/synthetic-restore-$CASE"
      jq --arg op "$FAKE_OP" '{name:$op,done:true,response:(.+{"@type":"type.googleapis.com/google.cloud.run.v2.Service"})}' "$FAKE_POST" > "$RESPONSE";;
    restored) cat "$FAKE_POST" > "$RESPONSE";;
    *) return 1;;
  esac
}
for CASE in ready async changed-baseline existing-revision wrong-serving-image lost-ack-unchanged lost-ack-candidate operation404 malformed-done wrong-revision-identity unready-candidate unsafe-traffic foreign-generation foreign-field restoration-error closure-error null-parent; do
  pal_release_init
  EVIDENCE="$ROOT/controller-offline/$CASE"; mkdir -m 700 "$EVIDENCE" || exit 1
  BASELINE="$EVIDENCE/baseline.json"; CANDIDATE="$EVIDENCE/candidate.json"; FAKE_POST="$BASELINE"
  FAKE_OP="projects/pal-safety-hub-staging/locations/us-central1/operations/synthetic-$CASE"
  jq -n --arg s "$SERVICE" '{name:$s,uid:"33a5f4a6-88e8-48c4-8b44-0f99834a782f",generation:"6",observedGeneration:"6",etag:"synthetic-etag",reconciling:false,labels:{preserve:"synthetic"},buildConfig:{enableAutomaticUpdates:true,runtime:"nodejs22",sourceLocation:"synthetic"},latestReadyRevision:($s+"/revisions/createpublicintakeuploadv2-00005-ril"),latestCreatedRevision:($s+"/revisions/createpublicintakeuploadv2-00006-csg"),traffic:[{type:"TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST",percent:100}],trafficStatuses:[{revision:"createpublicintakeuploadv2-00005-ril",percent:100}],template:{labels:{preserve:"synthetic"},annotations:{preserve:"synthetic"},serviceAccount:"pal-staging-vault-download@pal-safety-hub-staging.iam.gserviceaccount.com",timeout:"60s",maxInstanceRequestConcurrency:80,scaling:{maxInstanceCount:20},containers:[{name:"worker",image:"synthetic-old-image",baseImageUri:"synthetic-base",env:[{name:"GCLOUD_PROJECT",value:"pal-safety-hub-staging"},{name:"PRESERVE_ME",value:"synthetic-value"}],resources:{limits:{cpu:"1",memory:"256Mi"},cpuIdle:true},ports:[{containerPort:8080}],startupProbe:{tcpSocket:{port:8080}}}]}}' > "$BASELINE" || exit 1
  RC=0; pal_release_controller 2> "$EVIDENCE/stderr.txt" || RC=$?
  case "$CASE" in
    ready|async) [[ $RC == 0 && $APPLIES == 1 && $RESTORES == 0 && $PRIMARY == CANDIDATE_READY_DISABLED_NO_TRAFFIC && $CLOSURE == OLD_TRAFFIC_RETAINED ]] || exit 1;;
    changed-baseline|existing-revision|wrong-serving-image) [[ $RC != 0 && $APPLIES == 0 && $RESTORES == 0 && $CLOSURE == NO_MUTATION_DISPATCHED ]] || exit 1;;
    lost-ack-unchanged) [[ $RC != 0 && $APPLIES == 1 && $RESTORES == 0 && $CLOSURE == BASELINE_UNCHANGED ]] || exit 1;;
    unsafe-traffic) [[ $RC != 0 && $APPLIES == 1 && $RESTORES == 1 && $CLOSURE == OLD_TRAFFIC_RESTORED ]] || exit 1;;
    restoration-error) [[ $RC != 0 && $APPLIES == 1 && $RESTORES == 1 && $CLOSURE == POST_STATE_UNCONFIRMED ]] || exit 1;;
    foreign-generation|foreign-field|closure-error|null-parent) [[ $RC != 0 && $APPLIES == 1 && $RESTORES == 0 && $CLOSURE == POST_STATE_UNCONFIRMED ]] || exit 1;;
    *) [[ $RC != 0 && $APPLIES == 1 && $RESTORES == 0 && $CLOSURE == OLD_TRAFFIC_RETAINED ]] || exit 1;;
  esac
  (( REQUESTS <= 32 && APPLIES <= 1 && RESTORES <= 1 )) || exit 1
  case "$CASE" in
    ready|operation404|wrong-revision-identity|unready-candidate|foreign-generation|foreign-field|closure-error|null-parent) [[ $REQUESTS == 6 ]] || exit 1;;
    async|restoration-error) [[ $REQUESTS == 7 ]] || exit 1;;
    unsafe-traffic) [[ $REQUESTS == 8 ]] || exit 1;;
    changed-baseline) [[ $REQUESTS == 1 ]] || exit 1;;
    wrong-serving-image) [[ $REQUESTS == 2 ]] || exit 1;;
    existing-revision) [[ $REQUESTS == 3 ]] || exit 1;;
    lost-ack-unchanged|lost-ack-candidate|malformed-done) [[ $REQUESTS == 5 ]] || exit 1;;
  esac
  [[ ! -e $ROOT/controller-offline/forbidden-calls.txt ]] || exit 1
  jq -cn --arg name "$CASE" --arg primary "$PRIMARY" --arg closure "$CLOSURE" --argjson exit "$RC" --argjson requests "$REQUESTS" --argjson applies "$APPLIES" --argjson restores "$RESTORES" '{name:$name,status:"PASS",exit:$exit,primary:$primary,closure:$closure,requests:$requests,applies:$applies,restores:$restores}' >> "$ROOT/controller-offline/results.jsonl" || exit 1
done
[[ $(wc -l < "$ROOT/controller-offline/results.jsonl") == 17 ]] || exit 1
sha256sum validate.sh candidate.jq release.sh release-offline.sh > native-pass.sha256 || exit 1
printf '17 NEW controller cases PASS; fake transport only; no deployment approval\n'
