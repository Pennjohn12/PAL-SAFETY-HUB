#!/usr/bin/env bash
# Future Cloud Shell native qualification of the SAME supervisor functions.
# Replaces only transport and sleep; no gcloud, credentials, curl or build call.
# All synthetic receipts and the qualification record are retained.
set +x
set -uo pipefail
umask 077
[[ "$#" == 1 && "$1" == --offline-only ]] || exit 1
HERE=/home/jvpanettiere/.pal-align-r05
[[ "$(pwd -P)" == "$HERE" && ! -L "$HERE" && "$(stat -c %a "$HERE")" == 700 ]] || exit 1
[[ ! -e "$HERE/offline-evidence" && ! -L "$HERE/offline-evidence" && ! -e "$HERE/offline-pass.sha256" && ! -L "$HERE/offline-pass.sha256" ]] || exit 1
bash -n "$HERE/candidate-build.sh" || exit 1
source "$HERE/candidate-build.sh" || exit 1
mkdir -m 700 -- "$HERE/offline-evidence" || exit 1
sleep() { :; }
pal_http() {
  local phase="$1" method="$2" url="$3" body="${4:-}" kind="${5:-application/json}" expected_method=GET
  pal_journal "$phase" "$method" "$url" || return 1
  REQUESTS=$((REQUESTS+1)); HTTP=200; RESPONSE="$EVIDENCE/response-$REQUESTS.json"
  case "$phase" in source-create|build-create|owned-cancel) expected_method=POST;; esac
  [[ "$method" == "$expected_method" ]] || return 1
  case "$phase" in
    source-absence|image-absence)
      HTTP=404; printf '{"error":{"code":404}}\n' > "$RESPONSE"
      if [[ "$CASE" == existing-source && "$phase" == source-absence ]]; then HTTP=200; fi;;
    source-create|source-readback)
      if [[ "$CASE" == lost-upload && "$phase" == source-create ]]; then return 1; fi
      [[ "$phase" != source-create || ( "$url" == *'ifGenerationMatch=0' && "$body" == "$ROOT/source.tar.gz" && "$kind" == application/gzip ) ]] || return 1
      jq -n --argjson p "$PLAN" '{bucket:$p.source.bucket,name:$p.source.object,size:($p.source.bytes|tostring),md5Hash:$p.source.md5Hash,crc32c:$p.source.crc32c,contentType:"application/gzip",generation:"1234567890123456",metageneration:"1"}' > "$RESPONSE"
      if [[ "$CASE" == bad-upload-hash && "$phase" == source-create ]]; then
        jq '.crc32c="AAAAAA=="' "$RESPONSE" > "$EVIDENCE/altered.json"; RESPONSE="$EVIDENCE/altered.json"
      fi
      if [[ "$CASE" == changed-generation && "$phase" == source-readback ]]; then
        jq '.generation="1234567890123457"' "$RESPONSE" > "$EVIDENCE/altered.json"; RESPONSE="$EVIDENCE/altered.json"
      fi;;
    build-create)
      jq -e --arg g "$GENERATION" '.source.storageSource.generation==$g and .timeout=="900s" and .queueTtl=="300s"' "$body" >/dev/null || return 1
      [[ "$CASE" != lost-create ]] || return 1
      jq -n --argjson b "$BUILD" '{metadata:{build:$b}}' > "$RESPONSE"
      if [[ "$CASE" == wrong-create-owner ]]; then
        jq '.metadata.build.tags=["another-build"]' "$RESPONSE" > "$EVIDENCE/altered.json"; RESPONSE="$EVIDENCE/altered.json"
      fi;;
    build-get)
      [[ "$url" == *"/$OWNED_ID?projectId=$PROJECT&id=$OWNED_ID" ]] || return 1
      [[ "$CASE" != read-failure && "$CASE" != closure-failure ]] || return 1
      jq -n --argjson b "$BUILD" --arg sha "$SOURCE_SHA_B64" --argjson p "$PLAN" '
        $b+{status:"SUCCESS",steps:[$b.steps[]+{status:"SUCCESS"}],sourceProvenance:{resolvedStorageSource:$b.source.storageSource,fileHashes:{archive:{fileHash:[{type:"SHA256",value:$sha}]}}},results:{images:[{name:$p.image,digest:("sha256:"+("a"*64))}]}}
      ' > "$RESPONSE"
      if [[ "$CASE" == bad-provenance ]]; then
        jq '.sourceProvenance.resolvedStorageSource.generation="9"' "$RESPONSE" > "$EVIDENCE/altered.json"; RESPONSE="$EVIDENCE/altered.json"
      fi;;
    owned-cancel|closure-get)
      [[ -n "$OWNED_ID" && "$OWNED_ID" == 11111111-2222-3333-4444-555555555555 ]] || return 1
      [[ "$CASE" != closure-failure ]] || return 1
      if [[ "$phase" == owned-cancel ]]; then
        jq -e --arg id "$OWNED_ID" '.id==$id and .projectId=="pal-safety-hub-staging"' "$body" >/dev/null || return 1
      fi
      # Cancel acknowledgement is deliberately WORKING; only the next GET closes.
      if [[ "$phase" == owned-cancel ]]; then STATE=WORKING; else STATE=CANCELLED; fi
      jq -n --argjson b "$BUILD" --arg state "$STATE" '$b+{status:$state}' > "$RESPONSE";;
    *) return 1;;
  esac
}
for CASE in happy existing-source lost-upload bad-upload-hash changed-generation lost-create wrong-create-owner read-failure closure-failure bad-provenance; do
  pal_initialize || exit 1
  EVIDENCE="$ROOT/offline-evidence/$CASE"; mkdir -m 700 -- "$EVIDENCE" || exit 1
  SOURCE_SHA_B64=$(jq -er .source.sha256Base64 <<<"$PLAN") || exit 1
  BUILD=$(jq -cn --argjson cfg "$EXPECTED" --argjson p "$PLAN" '$cfg+{id:"11111111-2222-3333-4444-555555555555",name:("projects/"+$p.project+"/locations/us-central1/builds/11111111-2222-3333-4444-555555555555"),projectId:$p.project,status:"QUEUED",source:{storageSource:{bucket:$p.source.bucket,object:$p.source.object,generation:"1234567890123456"}}}') || exit 1
  RUN_RC=0; pal_run || RUN_RC=$?
  CLOSE_RC=0; pal_close || CLOSE_RC=$?
  case "$CASE" in
    happy) [[ "$RUN_RC" == 0 && "$PRIMARY" == BUILD_SUCCEEDED_NOT_DEPLOYED && "$CLOSURE" == TERMINAL_SUCCESS && "$CANCELS" == 0 ]] || exit 1;;
    existing-source) [[ "$RUN_RC" != 0 && "$UPLOADS" == 0 && "$CREATES" == 0 && "$CANCELS" == 0 ]] || exit 1;;
    lost-upload|bad-upload-hash|changed-generation) [[ "$RUN_RC" != 0 && "$UPLOADS" == 1 && "$CREATES" == 0 && "$CANCELS" == 0 ]] || exit 1;;
    lost-create|wrong-create-owner) [[ "$RUN_RC" != 0 && "$CREATES" == 1 && -z "$OWNED_ID" && "$CANCELS" == 0 ]] || exit 1;;
    read-failure) [[ "$RUN_RC" != 0 && "$PRIMARY" == BUILD_OBSERVATION && "$CANCELS" == 1 && "$CLOSURE" == TERMINAL_CANCELLED && "$CLOSE_RC" == 0 ]] || exit 1;;
    closure-failure) [[ "$RUN_RC" != 0 && "$PRIMARY" == BUILD_OBSERVATION && "$CANCELS" == 1 && "$CLOSE_RC" != 0 && "$CLOSURE" == CANCELLATION_OUTCOME_UNCONFIRMED ]] || exit 1;;
    bad-provenance) [[ "$RUN_RC" != 0 && "$PRIMARY" == BUILD_PROVENANCE_MISMATCH && "$CANCELS" == 0 && "$CLOSURE" == TERMINAL_SUCCESS ]] || exit 1;;
  esac
  printf '%s PASS\n' "$CASE" >> "$ROOT/offline-evidence/results.txt"
done
# No receipt exists on any failed case. Build entrypoint requires all four pins.
sha256sum source.tar.gz build.json candidate-build.sh offline-check.sh > offline-pass.sha256 || exit 1
printf '10 native offline cases passed; no network or credentials used\n'
