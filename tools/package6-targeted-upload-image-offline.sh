#!/usr/bin/env bash
# Native qualification of the generated R08 supervisor; all transport is fake.
set -uo pipefail
umask 077
[[ $# == 1 && $1 == --offline-only ]] || exit 1
HERE=/home/jvpanettiere/.pal-align-r08
[[ $PWD == "$HERE" && ! -L "$HERE" && $(stat -c %a "$HERE") == 700 ]] || exit 1
[[ ! -e offline-evidence && ! -e offline-pass.sha256 ]] || exit 1
bash -n candidate-build.sh || exit 1
jq -r '.steps[0].script' build.json > envelope-syntax.sh || exit 1
bash -n envelope-syntax.sh || exit 1
awk -F "'" '/^printf / {print $4}' envelope-syntax.sh | base64 -d > worker-syntax.sh || exit 1
bash -n worker-syntax.sh || exit 1
source candidate-build.sh || exit 1
mkdir -m 700 offline-evidence || exit 1
sleep() { :; }
pal_http() {
  local phase=$1 method=$2 url=$3 body=${4:-}
  pal_journal "$phase" "$method" "$url" || return 1
  REQUESTS=$((REQUESTS+1)); HTTP=200; RESPONSE="$EVIDENCE/response-$REQUESTS.json"
  case "$phase" in
    build-create)
      [[ $method == POST && $body == "$ROOT/build.json" && $CASE != lost-create ]] || return 1
      jq -n --argjson b "$BUILD" '{metadata:{build:$b}}' > "$RESPONSE"
      case "$CASE" in
        wrong-owner) jq '.metadata.build.tags=["other"]' "$RESPONSE" > "$EVIDENCE/changed.json"; RESPONSE="$EVIDENCE/changed.json";;
        changed-script) jq '.metadata.build.steps[0].script+="\ntrue"' "$RESPONSE" > "$EVIDENCE/changed.json"; RESPONSE="$EVIDENCE/changed.json";;
      esac;;
    build-get)
      [[ $method == GET && $url == *"/$OWNED_ID?projectId=$PROJECT&id=$OWNED_ID" && $CASE != read-failure && $CASE != closure-failure ]] || return 1
      jq -n --argjson b "$BUILD" '$b+{status:"SUCCESS",steps:[$b.steps[0]+{status:"SUCCESS"}]}' > "$RESPONSE"
      case "$CASE" in
        failed-step) jq '.status="FAILURE"|.steps[0].status="FAILURE"' "$RESPONSE" > "$EVIDENCE/changed.json"; RESPONSE="$EVIDENCE/changed.json";;
        false-success) jq '.steps[0].status="FAILURE"' "$RESPONSE" > "$EVIDENCE/changed.json"; RESPONSE="$EVIDENCE/changed.json";;
      esac;;
    owned-cancel|closure-get)
      [[ $OWNED_ID == 11111111-2222-3333-4444-555555555555 && $CASE != closure-failure ]] || return 1
      if [[ $phase == owned-cancel ]]; then
        [[ $method == POST && $url == *"/$OWNED_ID:cancel" ]] || return 1
        jq -e --arg id "$OWNED_ID" '.id==$id and .projectId=="pal-safety-hub-staging"' "$body" >/dev/null || return 1
        STATE=WORKING
      else [[ $method == GET ]] || return 1; STATE=CANCELLED; fi
      jq -n --argjson b "$BUILD" --arg state "$STATE" '$b+{status:$state}' > "$RESPONSE";;
    qualification-logs)
      [[ $method == POST && $url == https://logging.googleapis.com/v2/entries:list ]] || return 1
      jq -n --arg p "$PROJECT" --arg id "$OWNED_ID" '{entries:[{resource:{type:"build",labels:{project_id:$p,build_id:$id}},logName:("projects/"+$p+"/logs/cloudbuild"),textPayload:"{\"disabledUploadDenied\":true}"},{resource:{type:"build",labels:{project_id:$p,build_id:$id}},logName:("projects/"+$p+"/logs/cloudbuild"),textPayload:"PAL_R08_WORKER PRIMARY=QUALIFIED CLOSURE=OWNED_CONTAINER_STOPPED"}]}' > "$RESPONSE"
      if [[ $CASE == missing-worker-evidence ]]; then jq '.entries=[]' "$RESPONSE" > "$EVIDENCE/changed.json"; RESPONSE="$EVIDENCE/changed.json"; fi;;
    *) return 1;;
  esac
}
for CASE in happy lost-create wrong-owner changed-script read-failure closure-failure failed-step false-success missing-worker-evidence; do
  pal_initialize || exit 1
  EVIDENCE="$ROOT/offline-evidence/$CASE"; mkdir -m 700 "$EVIDENCE" || exit 1
  BUILD=$(jq -cn --argjson c "$EXPECTED" --arg p "$PROJECT" '$c+{id:"11111111-2222-3333-4444-555555555555",name:("projects/"+$p+"/locations/us-central1/builds/11111111-2222-3333-4444-555555555555"),projectId:$p,status:"QUEUED"}') || exit 1
  RUN_RC=0; pal_run || RUN_RC=$?
  CLOSE_RC=0; pal_close || CLOSE_RC=$?
  [[ $UPLOADS == 0 && $CREATES == 1 ]] || exit 1
  case "$CASE" in
    happy) [[ $RUN_RC == 0 && $PRIMARY == BUILD_SUCCEEDED_NOT_DEPLOYED && $CLOSURE == TERMINAL_SUCCESS && $CANCELS == 0 ]] || exit 1;;
    lost-create|wrong-owner|changed-script) [[ $RUN_RC != 0 && -z $OWNED_ID && $CANCELS == 0 ]] || exit 1;;
    read-failure) [[ $RUN_RC != 0 && $PRIMARY == BUILD_OBSERVATION && $CLOSURE == TERMINAL_CANCELLED && $CANCELS == 1 && $CLOSE_RC == 0 ]] || exit 1;;
    closure-failure) [[ $RUN_RC != 0 && $CANCELS == 1 && $CLOSE_RC != 0 && $CLOSURE == CANCELLATION_OUTCOME_UNCONFIRMED ]] || exit 1;;
    failed-step) [[ $RUN_RC != 0 && $PRIMARY == BUILD_FAILURE && $CLOSURE == TERMINAL_FAILURE && $CANCELS == 0 ]] || exit 1;;
    false-success) [[ $RUN_RC != 0 && $PRIMARY == IMAGE_QUALIFICATION_NOT_CONFIRMED && $CLOSURE == TERMINAL_SUCCESS && $CANCELS == 0 ]] || exit 1;;
    missing-worker-evidence) [[ $RUN_RC != 0 && $PRIMARY == IMAGE_EVIDENCE_UNCONFIRMED && $CLOSURE == TERMINAL_SUCCESS && $CANCELS == 0 ]] || exit 1;;
  esac
  printf '%s PASS\n' "$CASE" >> offline-evidence/results.txt
done
sha256sum build.json candidate-build.sh offline-check.sh > offline-pass.sha256 || exit 1
printf '9 R08 native fake-transport checks passed; no credentials or network\n'
