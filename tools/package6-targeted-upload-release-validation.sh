#!/usr/bin/env bash
# ALIGN-R11 proposal: validateOnly. No deployment/traffic change branch exists.
# Transport/admission follows the accepted R10 reader; no automatic retry.
pal_r11_init() {
  ROOT=/home/jvpanettiere/.pal-align-r14
  EVIDENCE="$ROOT/evidence"
  BASELINE=/home/jvpanettiere/.pal-align-r10/evidence/service.json
  SERVICE='projects/pal-safety-hub-staging/locations/us-central1/services/createpublicintakeuploadv2'
  API="https://run.googleapis.com/v2/$SERVICE"
  VALIDATION_URL="$API?updateMask=template%2Ctraffic%2CbuildConfig.enableAutomaticUpdates&validateOnly=true&allowMissing=false"
  REQUESTS=0; VALIDATIONS=0; TOKEN=''; OP=''; PRIMARY=NOT_STARTED; CLOSURE=NOT_OBSERVED
  DEADLINE=$((SECONDS+420))
}
pal_r11_http() {
  local phase=$1 method=$2 url=$3 body=${4:-} remaining rc
  case "$phase:$method:$url" in
    "current:GET:$API"|"unchanged:GET:$API"|"serving:GET:$API/revisions/createpublicintakeuploadv2-00005-ril") ;;
    "validate:PATCH:$VALIDATION_URL") (( VALIDATIONS == 0 )) || return 1; VALIDATIONS=1;;
    "operation:GET:https://run.googleapis.com/v2/$OP") [[ -n $OP && $OP =~ ^projects/(pal-safety-hub-staging|353920863212)/locations/us-central1/operations/[A-Za-z0-9_-]{1,128}$ ]] || return 1;;
    *) return 1;;
  esac
  (( REQUESTS < 6 && SECONDS < DEADLINE )) || return 1
  jq -cn --arg phase "$phase" --arg method "$method" --arg target "$url" --argjson sequence "$((REQUESTS+1))" '{phase:$phase,method:$method,target:$target,sequence:$sequence}' >> "$EVIDENCE/requests.jsonl" || return 1
  REQUESTS=$((REQUESTS+1)); RESPONSE="$EVIDENCE/response-$REQUESTS.json"
  [[ ! -e $RESPONSE && ! -L $RESPONSE ]] || return 1
  remaining=$((DEADLINE-SECONDS)); (( remaining > 45 )) && remaining=45
  local -a args=(--silent --show-error --retry 0 --proto '=https' --connect-timeout 15 --max-time "$remaining" --max-filesize 262144 --request "$method" --output "$RESPONSE" --write-out '%{http_code}' --url "$url")
  [[ -z $body ]] || args+=(--header 'Content-Type: application/json' --data-binary "@$body")
  HTTP=$(printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" | curl --config - "${args[@]}" 2>/dev/null)
  rc=$?; (( rc == 0 && $(wc -c < "$RESPONSE") <= 262144 )) || return 1
  [[ $HTTP == 200 ]] && jq -e 'type=="object" and (.error//null)==null' "$RESPONSE" >/dev/null
}
# googleapis/googleapis fc38bc195c0db21fbf363f2b6d824b191e7496d1:
# RevisionScaling.min_instance_count and BuildConfig.enable_automatic_updates
# have implicit proto3 presence. Only absent scalar defaults are normalized.
# Missing parents, explicit null/wrong types and non-default values stay denied.
# This does not accept metadata-only, unfinished or missing Operations.
pal_r11_response_matches() {
  jq -e --slurpfile p "$1" '
    def scaling_defaults:
      if type!="object" then error("SCALING_OBJECT_REQUIRED")
      elif has("minInstanceCount") then .
      else .+{minInstanceCount:0} end;
    def automatic_updates_off:
      if type!="object" then false
      elif has("enableAutomaticUpdates") then .enableAutomaticUpdates==false
      else true end;
    .done==true and (.error//null)==null and .response.name==$p[0].name and
    .response.template.containers==$p[0].template.containers and
    .response.template.serviceAccount==$p[0].template.serviceAccount and
    (.response.template.scaling|scaling_defaults)==$p[0].template.scaling and
    .response.template.revision==$p[0].template.revision and
    .response.traffic==$p[0].traffic and
    (.response.buildConfig|automatic_updates_off)
  ' "$2" >/dev/null
}
pal_r11_run() {
  local current serving i
  PRIMARY=BASELINE_CHECK
  pal_r11_http current GET "$API" || return 1; current=$RESPONSE
  jq -en --slurpfile b "$BASELINE" --slurpfile c "$current" '$b[0]==$c[0]' >/dev/null || return 1
  PRIMARY=SERVING_REVISION_CHECK
  pal_r11_http serving GET "$API/revisions/createpublicintakeuploadv2-00005-ril" || return 1; serving=$RESPONSE
  jq -e --arg service "$SERVICE" --slurpfile c "$current" '
    .name==($service+"/revisions/createpublicintakeuploadv2-00005-ril") and
    .serviceAccount=="353920863212-compute@developer.gserviceaccount.com" and
    (.containers|length)==1 and
    (.containers[0].image|type)=="string" and
    (.containers[0].env|sort_by(.name))==($c[0].template.containers[0].env|sort_by(.name)) and
    any(.conditions[]?;.type=="Ready" and .state=="CONDITION_SUCCEEDED")
  ' "$serving" >/dev/null || return 1
  # Retain the provider's actual revision representation for review. A validation
  # response is not an immutable serving-image or restoration qualification.
  jq '{name,serviceAccount,createTime,updateTime,conditions,containers:[.containers[]|{image,resources,ports,startupProbe}]}' "$serving" > "$EVIDENCE/serving-review.json" || return 1
  PRIMARY=CANDIDATE_COMPOSITION
  jq -f "$ROOT/candidate.jq" "$current" > "$EVIDENCE/candidate.json" || return 1
  PRIMARY=VALIDATION_UNCONFIRMED
  pal_r11_http validate PATCH "$VALIDATION_URL" "$EVIDENCE/candidate.json" || return 1
  OP=$(jq -er '.name|select(type=="string")' "$RESPONSE") || return 1
  [[ $OP =~ ^projects/(pal-safety-hub-staging|353920863212)/locations/us-central1/operations/[A-Za-z0-9_-]{1,128}$ ]] || return 1
  for ((i=0;i<2;i++)); do
    [[ $(jq -r '.done//false' "$RESPONSE") != true ]] || break
    sleep 10
    pal_r11_http operation GET "https://run.googleapis.com/v2/$OP" || return 1
    jq -e --arg op "$OP" '.name==$op and (.error//null)==null' "$RESPONSE" >/dev/null || return 1
  done
  pal_r11_response_matches "$EVIDENCE/candidate.json" "$RESPONSE" || return 1
  PRIMARY=VALIDATED_SERVICE_UNCHANGED_UNCONFIRMED
  pal_r11_http unchanged GET "$API" || return 1
  jq -en --slurpfile b "$BASELINE" --slurpfile c "$RESPONSE" '$b[0]==$c[0]' >/dev/null || return 1
  CLOSURE=SERVICE_UNCHANGED; PRIMARY=VALIDATED_NOT_DEPLOYED
}
pal_r11_finish() {
  local rc=$1
  trap - EXIT INT TERM
  TOKEN=''; unset TOKEN
  jq -n --arg primary "$PRIMARY" --arg closure "$CLOSURE" --arg operation "$OP" --argjson requests "$REQUESTS" --argjson validations "$VALIDATIONS" '{id:"ALIGN-R11",primary:$primary,closure:$closure,operation:$operation,requests:$requests,validations:$validations,deployed:false,cleanupRun:false}' > "$EVIDENCE/result.json" || rc=1
  [[ $PRIMARY == VALIDATED_NOT_DEPLOYED && $CLOSURE == SERVICE_UNCHANGED ]] || rc=1
  printf 'ALIGN_R11 PRIMARY=%s CLOSURE=%s REQUESTS=%s\n' "$PRIMARY" "$CLOSURE" "$REQUESTS"
  exit "$rc"
}
pal_r11_main() {
  set +x; set -uo pipefail; set -C; umask 077
  [[ $# == 1 && $1 == --approve-align-r11 ]] || return 1
  pal_r11_init
  [[ $PWD == "$ROOT" && ! -L $ROOT && $(stat -c '%U:%a' "$ROOT") == jvpanettiere:700 ]] || return 1
  [[ ! -e $EVIDENCE && ! -L $EVIDENCE && -f $BASELINE && ! -L $BASELINE ]] || return 1
  [[ $(stat -c '%U:%a' "$BASELINE") == jvpanettiere:600 && $(wc -c < "$BASELINE") == 7222 ]] || return 1
  [[ $(sha256sum "$BASELINE" | cut -d ' ' -f1) == 54952eb1a5614320067203019b78e3d4c52e486ba159780cd7d63620a6d351fa ]] || return 1
  [[ $(cat /usr/lib/google-cloud-sdk/VERSION) == 592.0.0 && $(jq --version) == jq-1.7 && $(curl --version | head -n1) == 'curl 8.5.0 '* ]] || return 1
  [[ -f offline-pass.sha256 && ! -L offline-pass.sha256 && $(wc -l < offline-pass.sha256) == 3 ]] || return 1
  [[ $(cut -c 67- offline-pass.sha256) == $'validate.sh\ncandidate.jq\noffline.sh' ]] || return 1
  sha256sum --check --status offline-pass.sha256 || return 1
  mkdir -m 700 "$EVIDENCE" || return 1
  trap 'pal_r11_finish $?' EXIT
  trap 'PRIMARY=INTERRUPTED; exit 1' INT TERM
  ulimit -f 512 || return 1
  timeout -k 5s 30s gcloud auth list --filter=status:ACTIVE --format='value(account)' > "$EVIDENCE/account.txt" 2> "$EVIDENCE/account-error.txt" || return 1
  [[ $(cat "$EVIDENCE/account.txt") == jvpanettiere@gmail.com ]] || return 1
  TOKEN=$(timeout -k 5s 30s gcloud auth print-access-token --account=jvpanettiere@gmail.com 2> "$EVIDENCE/token-error.txt") || return 1
  [[ -n $TOKEN && ${#TOKEN} -le 8192 && $TOKEN != *$'\n'* && $TOKEN != *$'\r'* && $TOKEN != *'"'* && $TOKEN != *'\'* ]] || return 1
  pal_r11_run
}
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then pal_r11_main "$@"; fi
