#!/usr/bin/env bash
# Source template. The local generator pins PLAN; direct execution of this
# unexpanded file fails. No work occurs when sourced by the offline harness.
PAL_PLAN_B64='__PAL_BUILD_PLAN_BASE64__'

pal_initialize() {
  PLAN=$(printf '%s' "$PAL_PLAN_B64" | base64 -d) || return 1
  ROOT=$(jq -er .root <<<"$PLAN") || return 1
  PROJECT=$(jq -er .project <<<"$PLAN"); BUCKET=$(jq -er .source.bucket <<<"$PLAN")
  OBJECT=$(jq -er .source.object <<<"$PLAN"); ACCOUNT=$(jq -er .account <<<"$PLAN")
  EXPECTED=$(cat "$ROOT/build.json") || return 1
  EVIDENCE="$ROOT/evidence"; REQUESTS=0; UPLOADS=0; CREATES=0; CANCELS=0
  OWNED_ID=''; GENERATION=''; TERMINAL=false; PRIMARY='NOT_STARTED'; CLOSURE='NO_BUILD_CREATED'
  TOKEN=''; HTTP=''; RESPONSE=''; START=$SECONDS; DEADLINE=$((SECONDS+1800))
}

pal_journal() {
  # Append admission before dispatch; never infer ownership from this entry.
  # A private local journal is evidence, not a filesystem durability claim.
  (( REQUESTS < 62 && SECONDS < DEADLINE )) || return 1
  jq -cn --arg phase "$1" --arg method "$2" --arg target "$3" --argjson sequence "$((REQUESTS+1))" \
    '{phase:$phase,method:$method,target:$target,sequence:$sequence}' >> "$EVIDENCE/requests.jsonl" || return 1
}

pal_http() {
  local phase="$1" method="$2" url="$3" body="${4:-}" kind="${5:-application/json}" left rc size
  case "$url" in
    https://storage.googleapis.com/*|https://cloudbuild.googleapis.com/*|https://artifactregistry.googleapis.com/*) ;;
    *) return 1;;
  esac
  pal_journal "$phase" "$method" "$url" || return 1
  REQUESTS=$((REQUESTS+1)); RESPONSE="$EVIDENCE/response-$(printf '%02d' "$REQUESTS").json"
  [[ ! -e "$RESPONSE" && ! -L "$RESPONSE" ]] || return 1
  left=$((DEADLINE-SECONDS)); (( left > 0 )) || return 1
  (( left > 45 )) && left=45
  local -a argv=(--silent --show-error --retry 0 --proto '=https' --connect-timeout 15 --max-time "$left"
    --max-filesize 262144 --request "$method" --output "$RESPONSE" --write-out '%{http_code}' --url "$url")
  if [[ -n "$body" ]]; then argv+=(--header "Content-Type: $kind" --data-binary "@$body"); fi
  # Token only in stdin: no command-line token, file, tracing, redirect or retry.
  HTTP=$(printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" | curl --config - "${argv[@]}" 2>/dev/null)
  rc=$?; (( rc == 0 )) || return 1
  size=$(wc -c < "$RESPONSE"); (( size <= 262144 )) || return 1
  [[ "$HTTP" =~ ^[0-9]{3}$ ]] && jq -e 'type=="object"' "$RESPONSE" >/dev/null
}

pal_object_ok() {
  jq -e --argjson p "$PLAN" --arg gen "${1:-}" '
    .bucket==$p.source.bucket and .name==$p.source.object and
    .size==($p.source.bytes|tostring) and .md5Hash==$p.source.md5Hash and .crc32c==$p.source.crc32c and
    .contentType=="application/gzip" and (.generation|type)=="string" and (.generation|test("^[1-9][0-9]{0,19}$")) and
    .metageneration=="1" and ($gen=="" or .generation==$gen)
  ' "$RESPONSE" >/dev/null
}

pal_build_ok() {
  # Match request association before taking cancellation authority. Default and
  # output fields may be added by Google; none may widen submitted execution.
  jq -e --argjson p "$PLAN" --argjson cfg "$EXPECTED" --arg gen "$GENERATION" --arg id "$OWNED_ID" '
    . as $b | (.id|type)=="string" and (.id|test("^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$")) and
    ($id=="" or .id==$id) and .projectId==$p.project and
    (.name==("projects/"+$p.project+"/locations/us-central1/builds/"+.id) or
     .name==("projects/"+$p.projectNumber+"/locations/us-central1/builds/"+.id)) and
    .source.storageSource=={bucket:$p.source.bucket,object:$p.source.object,generation:$gen} and
    .serviceAccount==$cfg.serviceAccount and .tags==$cfg.tags and .images==$cfg.images and
    .timeout==$cfg.timeout and .queueTtl==$cfg.queueTtl and
    [.steps[]|{id,name,args}]==$cfg.steps and
    ([.steps[]|(.env//[]),(.secretEnv//[]),(.volumes//[])]|all(length==0)) and
    ([.steps[]|.script//"",.entrypoint//""]|all(.=="")) and
    ([.steps[]|.allowFailure//false]|all(.==false)) and
    ([.steps[]|.allowExitCodes//[]]|all(length==0)) and
    .options.logging==$cfg.options.logging and .options.sourceProvenanceHash==$cfg.options.sourceProvenanceHash and
    ((.options.env//[])|length)==0 and ((.options.secretEnv//[])|length)==0 and
    ((.secrets//[])|length)==0 and (.availableSecrets//null)==null and
    ((.dependencies//[])|length)==0
  ' "$RESPONSE" >/dev/null
}

pal_status() {
  STATUS=$(jq -er .status "$RESPONSE") || return 1
  case "$STATUS" in
    SUCCESS|FAILURE|INTERNAL_ERROR|TIMEOUT|CANCELLED|EXPIRED) TERMINAL=true; CLOSURE="TERMINAL_$STATUS";;
    QUEUED|WORKING|PENDING) ;;
    *) return 1;;
  esac
}

pal_success_ok() {
  # Do not claim source/image association merely because status is SUCCESS.
  jq -e --argjson p "$PLAN" --arg gen "$GENERATION" --arg sha "$SOURCE_SHA_B64" '
    .sourceProvenance.resolvedStorageSource=={bucket:$p.source.bucket,object:$p.source.object,generation:$gen} and
    ([.sourceProvenance.fileHashes[]?.fileHash[]?|select(.type=="SHA256")|.value]==[$sha]) and
    (.results.images|length)==1 and .results.images[0].name==$p.image and
    (.results.images[0].digest|test("^sha256:[a-f0-9]{64}$")) and
    (.steps|length)==2 and ([.steps[].status]|all(.=="SUCCESS"))
  ' "$RESPONSE" >/dev/null
}

pal_run() {
  local encoded object_url tag_url body i
  encoded=$(jq -rn --arg v "$OBJECT" '$v|@uri') || return 1
  object_url="https://storage.googleapis.com/storage/v1/b/$BUCKET/o/$encoded"
  tag_url="https://artifactregistry.googleapis.com/v1/projects/$PROJECT/locations/us-central1/repositories/pal-reviewed-releases/packages/pal-p6-targeted-upload/tags/source-37976d7478c829ad"
  PRIMARY='DESTINATION_PREFLIGHT'
  pal_http source-absence GET "$object_url" || return 1
  [[ "$HTTP" == 404 ]] && jq -e '.error.code==404' "$RESPONSE" >/dev/null || return 1
  pal_http image-absence GET "$tag_url" || return 1
  [[ "$HTTP" == 404 ]] && jq -e '.error.code==404' "$RESPONSE" >/dev/null || return 1
  PRIMARY='UPLOAD_OUTCOME_UNCONFIRMED'; (( UPLOADS == 0 )) || return 1; UPLOADS=1
  pal_http source-create POST "https://storage.googleapis.com/upload/storage/v1/b/$BUCKET/o?uploadType=media&name=$encoded&ifGenerationMatch=0" "$ROOT/source.tar.gz" application/gzip || return 1
  [[ "$HTTP" == 200 ]] && pal_object_ok || return 1
  GENERATION=$(jq -er .generation "$RESPONSE") || return 1
  cp -- "$RESPONSE" "$EVIDENCE/source-create-receipt.json" || return 1
  PRIMARY='SOURCE_READBACK'
  pal_http source-readback GET "$object_url?generation=$GENERATION" || return 1
  [[ "$HTTP" == 200 ]] && pal_object_ok "$GENERATION" || return 1
  body="$EVIDENCE/build-request.json"
  jq --arg b "$BUCKET" --arg o "$OBJECT" --arg g "$GENERATION" \
    '.+{source:{storageSource:{bucket:$b,object:$o,generation:$g}}}' "$ROOT/build.json" > "$body" || return 1
  PRIMARY='BUILD_CREATE_OUTCOME_UNCONFIRMED'; (( CREATES == 0 )) || return 1; CREATES=1
  pal_http build-create POST "https://cloudbuild.googleapis.com/v1/projects/$PROJECT/locations/us-central1/builds?projectId=$PROJECT" "$body" || return 1
  [[ "$HTTP" == 200 ]] || return 1
  jq -e '.metadata.build|type=="object"' "$RESPONSE" >/dev/null || return 1
  jq '.metadata.build' "$RESPONSE" > "$EVIDENCE/create-build.json" || return 1
  RESPONSE="$EVIDENCE/create-build.json"
  pal_build_ok || return 1
  OWNED_ID=$(jq -er .id "$RESPONSE") || return 1
  CLOSURE='OWNED_BUILD_NOT_TERMINAL'; PRIMARY='BUILD_OBSERVATION'
  for ((i=0;i<50;i++)); do
    # Reserve 370 seconds for cancel + six separately bounded observations.
    (( SECONDS+415 < DEADLINE )) || return 1
    pal_http build-get GET "https://cloudbuild.googleapis.com/v1/projects/$PROJECT/locations/us-central1/builds/$OWNED_ID?projectId=$PROJECT&id=$OWNED_ID" || return 1
    [[ "$HTTP" == 200 ]] && pal_build_ok && pal_status || return 1
    if [[ "$TERMINAL" == true ]]; then
      [[ "$STATUS" == SUCCESS ]] || { PRIMARY="BUILD_$STATUS"; return 1; }
      PRIMARY='BUILD_PROVENANCE_MISMATCH'; pal_success_ok || return 1
      cp -- "$RESPONSE" "$EVIDENCE/accepted-build.json" || return 1
      PRIMARY='BUILD_SUCCEEDED_NOT_DEPLOYED'; return 0
    fi
    sleep 25
  done
  PRIMARY='SUPERVISION_LIMIT'; return 1
}

pal_close() {
  local body i
  [[ -n "$OWNED_ID" && "$TERMINAL" != true ]] || return 0
  CLOSURE='CANCELLATION_OUTCOME_UNCONFIRMED'
  (( CANCELS == 0 )) || return 1; CANCELS=1
  body="$EVIDENCE/cancel-request.json"
  jq -n --arg p "$PROJECT" --arg id "$OWNED_ID" '{projectId:$p,id:$id}' > "$body" || return 1
  # Closure is independently authorized only for the ID associated above.
  pal_http owned-cancel POST "https://cloudbuild.googleapis.com/v1/projects/$PROJECT/locations/us-central1/builds/$OWNED_ID:cancel" "$body" || return 1
  [[ "$HTTP" == 200 ]] && pal_build_ok || return 1
  # An accepted cancel is not evidence of completed shutdown. Observe separately.
  for ((i=0;i<6;i++)); do
    pal_http closure-get GET "https://cloudbuild.googleapis.com/v1/projects/$PROJECT/locations/us-central1/builds/$OWNED_ID?projectId=$PROJECT&id=$OWNED_ID" || return 1
    [[ "$HTTP" == 200 ]] && pal_build_ok && pal_status || return 1
    [[ "$TERMINAL" == true ]] && return 0
    sleep 10
  done
  CLOSURE='TERMINAL_STATE_UNCONFIRMED'; return 1
}

pal_finish() {
  trap - EXIT INT TERM
  local original="$1"
  pal_close || :
  TOKEN=''; unset TOKEN
  jq -n --arg primary "$PRIMARY" --arg closure "$CLOSURE" --arg buildId "$OWNED_ID" --arg generation "$GENERATION" \
    --argjson requests "$REQUESTS" --argjson uploads "$UPLOADS" --argjson creates "$CREATES" --argjson cancels "$CANCELS" \
    '{primary:$primary,closure:$closure,buildId:$buildId,sourceGeneration:$generation,requests:$requests,uploads:$uploads,creates:$creates,cancels:$cancels,deployed:false,cleanupRun:false}' \
    > "$EVIDENCE/result.json" || original=1
  [[ "$PRIMARY" == BUILD_SUCCEEDED_NOT_DEPLOYED && "$CLOSURE" == TERMINAL_SUCCESS ]] || original=1
  printf 'ALIGN-R05 %s; %s; evidence retained\n' "$PRIMARY" "$CLOSURE"
  exit "$original"
}

pal_main() {
  set +x
  set -uo pipefail
  umask 077
  [[ "$#" == 1 && "$1" == --approve-align-r05 ]] || return 1
  [[ "$UID" != 0 && "$(id -un)" == jvpanettiere ]] || return 1
  pal_initialize || return 1
  [[ "$ROOT" == /home/jvpanettiere/.pal-align-r05 && -d "$ROOT" && ! -L "$ROOT" && "$(stat -c %a "$ROOT")" == 700 && "$(stat -c %u "$ROOT")" == "$UID" ]] || return 1
  [[ ! -e "$EVIDENCE" && ! -L "$EVIDENCE" ]] || return 1
  local name digest
  for name in source.tar.gz build.json candidate-build.sh offline-check.sh; do
    [[ -f "$ROOT/$name" && ! -L "$ROOT/$name" && "$(stat -c %u "$ROOT/$name")" == "$UID" ]] || return 1
  done
  [[ "$(wc -c < "$ROOT/source.tar.gz")" == 54751 ]] || return 1
  digest=$(sha256sum "$ROOT/source.tar.gz"); [[ "${digest%% *}" == "$(jq -r .source.sha256 <<<"$PLAN")" ]] || return 1
  digest=$(sha256sum "$ROOT/build.json"); [[ "${digest%% *}" == "$(jq -r .configSha256 <<<"$PLAN")" ]] || return 1
  [[ "$(cat /usr/lib/google-cloud-sdk/VERSION)" == 592.0.0 && "$(jq --version)" == jq-1.7 && "$(curl --version | head -n1)" == 'curl 8.5.0 '* ]] || return 1
  # Qualification receipt binds this script and all three other inputs.
  [[ -f "$ROOT/offline-pass.sha256" && ! -L "$ROOT/offline-pass.sha256" && "$(wc -l < "$ROOT/offline-pass.sha256")" == 4 ]] || return 1
  [[ "$(cut -c 67- "$ROOT/offline-pass.sha256")" == $'source.tar.gz\nbuild.json\ncandidate-build.sh\noffline-check.sh' ]] || return 1
  (cd "$ROOT" && sha256sum --check --status offline-pass.sha256) || return 1
  mkdir -m 700 -- "$EVIDENCE" || return 1
  trap 'pal_finish $?' EXIT
  trap 'PRIMARY=INTERRUPTED; exit 1' INT TERM
  # Bound every output file, including credential-tool diagnostics, to at most
  # 256 KiB. Together with the request count this stays below the 24 MiB budget.
  ulimit -f 256 || return 1
  timeout --signal=TERM --kill-after=5 30 gcloud auth list --format=json > "$EVIDENCE/account.json" 2> "$EVIDENCE/account-error.txt" || return 1
  jq -e --arg a "$ACCOUNT" 'length==1 and .[0].account==$a and .[0].status=="ACTIVE"' "$EVIDENCE/account.json" >/dev/null || return 1
  TOKEN=$(timeout --signal=TERM --kill-after=5 30 gcloud auth print-access-token --account="$ACCOUNT" 2> "$EVIDENCE/auth-error.txt") || return 1
  [[ -n "$TOKEN" && ${#TOKEN} -le 16384 && "$TOKEN" != *$'\n'* && "$TOKEN" != *'"'* && "$TOKEN" != *'\'* ]] || return 1
  SOURCE_SHA_B64=$(jq -er .source.sha256Base64 <<<"$PLAN") || return 1
  pal_run
}
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then pal_main "$@"; fi
