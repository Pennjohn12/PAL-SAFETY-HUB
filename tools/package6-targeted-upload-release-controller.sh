#!/usr/bin/env bash
# Inactive preparation. No provider invocation is authorized by this source.
# validate.sh and candidate.jq are the existing reviewed primitives.
# A prior validateOnly 200/metadata/404 is NEVER accepted as completed validation.
pal_release_init() {
  pal_r11_init
  ROOT=/home/jvpanettiere/.pal-align-candidate-release-r01
  EVIDENCE="$ROOT/release-evidence"
  CANDIDATE="$EVIDENCE/candidate.json"
  REVISION=createpublicintakeuploadv2-align-r12
  OLD_REVISION=createpublicintakeuploadv2-00005-ril
  OLD_IMAGE='us-central1-docker.pkg.dev/pal-safety-hub-staging/gcf-artifacts/pal--safety--hub--staging__us--central1__request_sensitive_false_positive_review_v1@sha256:000fae07d22b8cbb73ae82eee3c42eb037b04051d127e14c5bf70662775cbed9'
  APPLY_URL="$API?updateMask=template%2Ctraffic%2CbuildConfig.enableAutomaticUpdates&validateOnly=false&allowMissing=false"
  RESTORE_URL="$API?updateMask=traffic&validateOnly=false&allowMissing=false"
  REQUESTS=0; APPLIES=0; RESTORES=0; OP=''; TOKEN=''
  PRIMARY=NOT_STARTED; CLOSURE=NOT_OBSERVED; CURRENT=''; RESPONSE=''; HTTP=''
  DEADLINE=$((SECONDS+600)); WORK_DEADLINE=$((SECONDS+480))
}
pal_release_admit() {
  local phase=$1 method=$2 url=$3 body=${4:-}
  (( REQUESTS < 32 && SECONDS < DEADLINE )) || return 1
  case "$phase:$method:$url" in
    "baseline:GET:$API"|"observe:GET:$API"|"restored:GET:$API"|"old:GET:$API/revisions/$OLD_REVISION"|"absent:GET:$API/revisions/$REVISION"|"candidate:GET:$API/revisions/$REVISION") [[ -z $body ]] || return 1;;
    "apply:PATCH:$APPLY_URL")
      [[ $body == "$CANDIDATE" ]] && (( APPLIES == 0 && RESTORES == 0 && SECONDS < WORK_DEADLINE )) || return 1
      APPLIES=1;;
    "restore:PATCH:$RESTORE_URL")
      [[ $body == "$EVIDENCE/restore-traffic.json" ]] && (( APPLIES == 1 && RESTORES == 0 )) || return 1
      RESTORES=1;;
    "operation:GET:https://run.googleapis.com/v2/$OP")
      [[ -z $body && $OP =~ ^projects/(pal-safety-hub-staging|353920863212)/locations/us-central1/operations/[A-Za-z0-9_-]{1,128}$ ]] || return 1;;
    *) return 1;;
  esac
  # Record dispatch BEFORE transport. A lost acknowledgement cannot permit retry.
  REQUESTS=$((REQUESTS+1))
  jq -cn --arg phase "$phase" --arg method "$method" --arg target "$url" --argjson sequence "$REQUESTS" '{phase:$phase,method:$method,target:$target,sequence:$sequence}' >> "$EVIDENCE/requests.jsonl" || return 1
  RESPONSE="$EVIDENCE/response-$REQUESTS.json"
  [[ ! -e $RESPONSE && ! -L $RESPONSE ]]
}
pal_release_http() {
  local phase=$1 method=$2 url=$3 body=${4:-} remaining rc
  pal_release_admit "$@" || return 1
  remaining=$((DEADLINE-SECONDS)); (( remaining > 30 )) && remaining=30
  (( remaining > 0 )) || return 1
  local -a args=(--silent --show-error --retry 0 --proto '=https' --connect-timeout 10 --max-time "$remaining" --max-filesize 262144 --request "$method" --output "$RESPONSE" --write-out '%{http_code}' --url "$url")
  [[ -z $body ]] || args+=(--header 'Content-Type: application/json' --data-binary "@$body")
  HTTP=$(printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" | curl --config - "${args[@]}" 2>/dev/null)
  rc=$?; (( rc == 0 && $(wc -c < "$RESPONSE") <= 262144 )) || return 1
  if [[ $phase == absent ]]; then
    [[ $HTTP == 404 ]] && jq -e '.error.code==404 and .error.status=="NOT_FOUND"' "$RESPONSE" >/dev/null
  else
    [[ $HTTP == 200 ]] && jq -e 'type=="object" and (.error//null)==null' "$RESPONSE" >/dev/null
  fi
}
pal_release_wait() {
  local i deadline=$1
  OP=$(jq -er '.name|select(type=="string")' "$RESPONSE") || return 1
  [[ $OP =~ ^projects/(pal-safety-hub-staging|353920863212)/locations/us-central1/operations/[A-Za-z0-9_-]{1,128}$ ]] || return 1
  for ((i=0;i<=12;i++)); do
    jq -e --arg op "$OP" '.name==$op and (.error//null)==null' "$RESPONSE" >/dev/null || return 1
    jq -e '((has("done")|not) or (.done|type)=="boolean")' "$RESPONSE" >/dev/null || return 1
    if jq -e '.done==true' "$RESPONSE" >/dev/null; then return 0; fi
    (( i < 12 && REQUESTS < 28 && SECONDS+10 < deadline )) || return 1
    sleep 10
    pal_release_http operation GET "https://run.googleapis.com/v2/$OP" || return 1
  done
  return 1
}
pal_release_old_traffic() {
  jq -e --arg old "$OLD_REVISION" '
    .traffic==[{type:"TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION",revision:$old,percent:100}] and
    (.trafficStatuses|type)=="array" and (.trafficStatuses|length)==1 and
    .trafficStatuses[0].revision==$old and .trafficStatuses[0].percent==100 and
    (.trafficStatuses[0] | keys - ["type","revision","percent"])==[]
  ' "$1" >/dev/null
}
# Compare every baseline field except the enumerated provider-maintained fields
# and the approved template/traffic/automatic-update changes. Unknown fields
# remain in the comparison. Only absent zero/false scalar defaults normalize.
pal_release_config_matches() {
  jq -e --slurpfile b "$BASELINE" --slurpfile p "$CANDIDATE" '
    def normalize:
      if (.template.scaling|type)!="object" or (.buildConfig|type)!="object" then error("MISSING_PARENT") else . end |
      if (.template.scaling|has("minInstanceCount")) then . else .template.scaling.minInstanceCount=0 end |
      if (.buildConfig|has("enableAutomaticUpdates")) then . else .buildConfig.enableAutomaticUpdates=false end;
    def stable: del(.generation,.observedGeneration,.reconciling,.conditions,.terminalCondition,.latestReadyRevision,.latestCreatedRevision,.trafficStatuses,.updateTime,.etag,.lastModifier,.traffic);
    (type=="object") and .name==$b[0].name and .uid==$b[0].uid and
    (.etag|type)=="string" and (.etag|length)>0 and .etag!=$b[0].etag and
    ((normalize|stable)==($b[0] | .template=$p[0].template | .buildConfig.enableAutomaticUpdates=false | normalize | stable))
  ' "$1" >/dev/null
}
pal_release_observe() {
  pal_release_http observe GET "$API" || return 1
  CURRENT=$RESPONSE
  if jq -en --slurpfile b "$BASELINE" --slurpfile s "$CURRENT" '$b[0]==$s[0]' >/dev/null; then
    CLOSURE=BASELINE_UNCHANGED; return 0
  fi
  pal_release_config_matches "$CURRENT" || return 1
  jq -e --arg revision "$SERVICE/revisions/$REVISION" '.generation=="7" and .latestCreatedRevision==$revision' "$CURRENT" >/dev/null || return 1
  if pal_release_old_traffic "$CURRENT"; then CLOSURE=OLD_TRAFFIC_RETAINED; return 0; fi
  # Only the exact candidate at expected generation7 is eligible. A foreign
  # generation/configuration is never overwritten. Fresh etag is mandatory.
  (( SECONDS+30 < DEADLINE )) || return 1
  jq --arg old "$OLD_REVISION" '{name,etag,traffic:[{type:"TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION",revision:$old,percent:100}]}' "$CURRENT" > "$EVIDENCE/restore-traffic.json" || return 1
  CLOSURE=RESTORATION_UNCONFIRMED
  pal_release_http restore PATCH "$RESTORE_URL" "$EVIDENCE/restore-traffic.json" || return 1
  pal_release_wait "$DEADLINE" || return 1
  jq -e --arg service "$SERVICE" --slurpfile r "$EVIDENCE/restore-traffic.json" '.response."@type"=="type.googleapis.com/google.cloud.run.v2.Service" and .response.name==$service and .response.traffic==$r[0].traffic' "$RESPONSE" >/dev/null || return 1
  pal_release_http restored GET "$API" || return 1
  CURRENT=$RESPONSE
  pal_release_config_matches "$CURRENT" && pal_release_old_traffic "$CURRENT" || return 1
  jq -e '.generation=="8" and .observedGeneration=="8" and ((has("reconciling")|not) or .reconciling==false)' "$CURRENT" >/dev/null || return 1
  CLOSURE=OLD_TRAFFIC_RESTORED
}
pal_release_run() {
  PRIMARY=BASELINE_CHECK
  pal_release_http baseline GET "$API" || return 1
  jq -en --slurpfile b "$BASELINE" --slurpfile s "$RESPONSE" '$b[0]==$s[0]' >/dev/null || return 1
  jq -f "$ROOT/candidate.jq" "$RESPONSE" > "$CANDIDATE" || return 1
  PRIMARY=SERVING_IMAGE_CHECK
  pal_release_http old GET "$API/revisions/$OLD_REVISION" || return 1
  jq -e --arg name "$SERVICE/revisions/$OLD_REVISION" --arg image "$OLD_IMAGE" '
    .name==$name and .serviceAccount=="353920863212-compute@developer.gserviceaccount.com" and
    (.containers|length)==1 and .containers[0].image==$image and
    any(.conditions[]?;.type=="Ready" and .state=="CONDITION_SUCCEEDED")
  ' "$RESPONSE" >/dev/null || return 1
  PRIMARY=CANDIDATE_ABSENCE_CHECK
  pal_release_http absent GET "$API/revisions/$REVISION" || return 1
  PRIMARY=RELEASE_UNCONFIRMED
  pal_release_http apply PATCH "$APPLY_URL" "$CANDIDATE" || return 1
  pal_release_wait "$WORK_DEADLINE" || return 1
  jq -e '.response."@type"=="type.googleapis.com/google.cloud.run.v2.Service"' "$RESPONSE" >/dev/null || return 1
  pal_r11_response_matches "$CANDIDATE" "$RESPONSE" || return 1
  PRIMARY=REVISION_UNCONFIRMED
  pal_release_http candidate GET "$API/revisions/$REVISION" || return 1
  jq -e --arg name "$SERVICE/revisions/$REVISION" --slurpfile p "$CANDIDATE" '
    def scaling_defaults: if type!="object" then error("SCALING_PARENT") elif has("minInstanceCount") then . else .+{minInstanceCount:0} end;
    .name==$name and .serviceAccount==$p[0].template.serviceAccount and
    .containers==$p[0].template.containers and
    (.scaling|scaling_defaults)==$p[0].template.scaling and
    .timeout==$p[0].template.timeout and .maxInstanceRequestConcurrency==$p[0].template.maxInstanceRequestConcurrency and
    any(.conditions[]?;.type=="Ready" and .state=="CONDITION_SUCCEEDED")
  ' "$RESPONSE" >/dev/null || return 1
  PRIMARY=POST_STATE_UNCONFIRMED
}
# The v2 Service field latest_ready_revision names the latest revision SERVING
# traffic (googleapis fc38bc1 service.proto:473). For this deliberately untagged,
# zero-traffic candidate it must remain the preserved serving revision. Candidate
# readiness is checked independently against its immutable Revision above.
pal_release_final_state_matches() {
  jq -e --arg created "$SERVICE/revisions/$REVISION" --arg serving "$SERVICE/revisions/$OLD_REVISION" '
    .generation=="7" and .observedGeneration=="7" and
    ((has("reconciling")|not) or .reconciling==false) and
    .terminalCondition.state=="CONDITION_SUCCEEDED" and
    .latestCreatedRevision==$created and .latestReadyRevision==$serving
  ' "$1" >/dev/null
}
pal_release_controller() {
  local rc=0
  pal_release_run || rc=$?
  if (( APPLIES == 0 )); then CLOSURE=NO_MUTATION_DISPATCHED; return 1; fi
  pal_release_observe || { CLOSURE=POST_STATE_UNCONFIRMED; return 1; }
  (( rc == 0 && RESTORES == 0 )) && [[ $CLOSURE == OLD_TRAFFIC_RETAINED ]] || return 1
  pal_release_final_state_matches "$CURRENT" || return 1
  PRIMARY=CANDIDATE_READY_DISABLED_NO_TRAFFIC
}
pal_release_finish() {
  local rc=$1
  trap - EXIT INT TERM
  TOKEN=''; unset TOKEN
  jq -n --arg primary "$PRIMARY" --arg closure "$CLOSURE" --argjson requests "$REQUESTS" --argjson applies "$APPLIES" --argjson restores "$RESTORES" '{primary:$primary,closure:$closure,requestAdmissions:$requests,candidateDispatchAdmissions:$applies,trafficRestorationAdmissions:$restores,priorValidateOnlyAccepted:false,appRequests:0,activation:false,cleanup:false}' > "$EVIDENCE/result.json" || rc=1
  [[ $PRIMARY == CANDIDATE_READY_DISABLED_NO_TRAFFIC && $CLOSURE == OLD_TRAFFIC_RETAINED ]] || rc=1
  printf 'PAL_RELEASE PRIMARY=%s CLOSURE=%s EXIT=%s\n' "$PRIMARY" "$CLOSURE" "$rc"
  exit "$rc"
}
pal_release_main() {
  set +x; set -uo pipefail; set -C; umask 077
  # Both literal acknowledgements would need a concrete separately approved
  # provider request. Native test approval never authorizes this entry point.
  [[ $# == 2 && $1 == --approved-staging-candidate && $2 == --prior-validate-only-unconfirmed ]] || return 1
  [[ $PWD == /home/jvpanettiere/.pal-align-candidate-release-r01 && ! -L $PWD && $(stat -c '%U:%a' "$PWD") == jvpanettiere:700 ]] || return 1
  case ${BASH_SOURCE[0]} in release.sh|./release.sh|"$PWD/release.sh") ;; *) return 1;; esac
  local file
  for file in validate.sh candidate.jq release.sh release-offline.sh native-pass.sha256; do
    [[ -f $file && ! -L $file && $(stat -c '%U:%a:%h' "$file") == jvpanettiere:600:1 ]] || return 1
  done
  [[ -f native-pass.sha256 && ! -L native-pass.sha256 && $(wc -l < native-pass.sha256) == 4 ]] || return 1
  [[ $(cut -c 67- native-pass.sha256) == $'validate.sh\ncandidate.jq\nrelease.sh\nrelease-offline.sh' ]] || return 1
  sha256sum --check --status native-pass.sha256 || return 1
  source ./validate.sh || return 1
  pal_release_init
  [[ ! -e $EVIDENCE && ! -L $EVIDENCE && -f $BASELINE && ! -L $BASELINE && $(stat -c '%U:%a:%h:%s' "$BASELINE") == jvpanettiere:600:1:7222 ]] || return 1
  [[ $(sha256sum "$BASELINE" | cut -d ' ' -f1) == 54952eb1a5614320067203019b78e3d4c52e486ba159780cd7d63620a6d351fa ]] || return 1
  [[ $(cat /usr/lib/google-cloud-sdk/VERSION) == 592.0.0 && $(jq --version) == jq-1.7 && $(curl --version | head -n1) == 'curl 8.5.0 '* ]] || return 1
  mkdir -m 700 "$EVIDENCE" || return 1
  trap 'pal_release_finish $?' EXIT
  trap 'PRIMARY=INTERRUPTED; exit 1' INT TERM
  ulimit -f 512 || return 1
  timeout -k 5s 30s gcloud auth list --filter=status:ACTIVE --format='value(account)' > "$EVIDENCE/account.txt" 2> "$EVIDENCE/account-error.txt" || return 1
  [[ $(cat "$EVIDENCE/account.txt") == jvpanettiere@gmail.com ]] || return 1
  TOKEN=$(timeout -k 5s 30s gcloud auth print-access-token --account=jvpanettiere@gmail.com 2> "$EVIDENCE/token-error.txt") || return 1
  [[ -n $TOKEN && ${#TOKEN} -le 8192 && $TOKEN != *$'\n'* && $TOKEN != *$'\r'* && $TOKEN != *'"'* && $TOKEN != *'\'* ]] || return 1
  pal_release_controller
}
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then pal_release_main "$@"; fi
