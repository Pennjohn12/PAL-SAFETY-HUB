#!/usr/bin/env bash
set -Eeuo pipefail

# Reviewed fail-safe orchestration for one Package 6 Option A Staging rehearsal.
# Run only from the reviewed repository commit after Control Room approval.
PROJECT="pal-safety-hub-staging"
REGION="us-central1"
SCAN_REGION="us-east1"
JOB="firebase-schedule-retryPendingInitialScansV1-us-central1"
CALLBACK_SERVICE="recordinitialscanresultv1"
SCANNER_SERVICE="pal-staging-malware-scanner"
SCANNER_SA="pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com"
VAULT_SA="pal-staging-vault-download@pal-safety-hub-staging.iam.gserviceaccount.com"
UNSCANNED_BUCKET="gs://pal-safety-hub-staging-clamav-unscanned"
ACCEPTED_REVISION="pal-staging-malware-scanner-00015-qvl"
ROLLBACK_REVISION="pal-staging-malware-scanner-00010-p6g"
ACCEPTED_DIGEST="sha256:e0de7bbb029eb9d342bd56b9e215fab33d39f27eb3fe23f42728ed920cedd7cb"
ACCEPTED_IMAGE="us-east1-docker.pkg.dev/pal-safety-hub-staging/malware-scanner/pal-clamav-scanner@$ACCEPTED_DIGEST"
AUTHORIZATION_ID="PAL_SYNTHETIC_AUTH_STAGING_RETRY_A8302026"
CALLBACK_URL="https://us-central1-pal-safety-hub-staging.cloudfunctions.net/recordInitialScanResultV1"
[[ -n "${REVIEWED_COMMIT:-}" ]] || { printf '%s\n' 'STOP: REVIEWED_COMMIT required' >&2; exit 1; }
[[ -n "${REVIEWED_SCRIPT_SHA256:-}" ]] || { printf '%s\n' 'STOP: REVIEWED_SCRIPT_SHA256 required' >&2; exit 1; }
REPO_ROOT="$(git rev-parse --show-toplevel)"
SCRIPT_PATH="$REPO_ROOT/tools/run-package6-staging-retry-rehearsal.sh"
SYNTHETIC_WORKTREE=""
DISABLED_WORKTREE=""
SETUP_STARTED=0
SYNTHETIC_DEPLOYED=0

die() { printf '%s\n' "STOP: $1" >&2; exit 1; }
job_state() { gcloud scheduler jobs describe "$JOB" --project "$PROJECT" --location "$REGION" --format='value(state)'; }
traffic_state() {
  local policy
  policy="$(gcloud run services describe "$SCANNER_SERVICE" --project "$PROJECT" --region "$SCAN_REGION" --format=json)" || return 2
  jq -e . >/dev/null <<<"$policy" || return 2
  jq -r 'if (.status.traffic | length) == 1 and .status.traffic[0].percent == 100 then .status.traffic[0].revisionName else "INVALID" end' <<<"$policy"
}
binding_state() {
  local json="$1" role="$2" member="$3"
  jq -e . >/dev/null <<<"$json" || return 2
  if jq -e --arg role "$role" --arg member "$member" '.bindings[]? | select(.role == $role) | .members[]? | select(. == $member)' >/dev/null <<<"$json"; then printf '%s\n' present; else printf '%s\n' absent; fi
}
callback_state() { local json; json="$(gcloud run services get-iam-policy "$CALLBACK_SERVICE" --project "$PROJECT" --region "$REGION" --format=json)" || return 2; binding_state "$json" roles/run.invoker "serviceAccount:$SCANNER_SA"; }
viewer_state() { local json; json="$(gcloud storage buckets get-iam-policy "$UNSCANNED_BUCKET" --project "$PROJECT" --format=json)" || return 2; binding_state "$json" roles/storage.objectViewer "serviceAccount:$VAULT_SA"; }
retry_env_state() {
  local json
  json="$(gcloud functions describe retryPendingInitialScansV1 --gen2 --project "$PROJECT" --region "$REGION" --format=json)" || return 2
  jq -e . >/dev/null <<<"$json" || return 2
  jq -ce '(.serviceConfig.environmentVariables // {}) as $env | {modePresent: ($env | has("PAL_INITIAL_SCAN_RETRY_MODE")),
    mode: ($env.PAL_INITIAL_SCAN_RETRY_MODE // ""), idPresent: ($env | has("PAL_INITIAL_SCAN_RETRY_AUTHORIZATION_ID")),
    id: ($env.PAL_INITIAL_SCAN_RETRY_AUTHORIZATION_ID // "")}' <<<"$json" || return 2
}
scanner_callback_env_state() {
  local json result
  json="$(gcloud run services describe "$SCANNER_SERVICE" --project "$PROJECT" --region "$SCAN_REGION" --format=json)" || return 2
  jq -e . >/dev/null <<<"$json" || return 2
  result="$(jq -r '.spec.template.spec.containers[0].env // [] | any(.name == "PAL_INITIAL_SCAN_CALLBACK_URL")' <<<"$json")" || return 2
  case "$result" in true) printf '%s\n' present ;; false) printf '%s\n' absent ;; *) return 2 ;; esac
}

deploy_disabled() {
  local env="$DISABLED_WORKTREE/functions-public-intake/.env.pal-safety-hub-staging"
  [[ "$(git -C "$DISABLED_WORKTREE" rev-parse HEAD)" == "$REVIEWED_COMMIT" ]] || return 1
  grep -qx 'PAL_INITIAL_SCAN_RETRY_MODE=disabled' "$env" || return 1
  grep -qx 'PAL_INITIAL_SCAN_RETRY_AUTHORIZATION_ID=' "$env" || return 1
  (cd "$DISABLED_WORKTREE" && firebase deploy --project "$PROJECT" --only functions:retryPendingInitialScansV1 --non-interactive)
}
restore() {
  local failed=0
  set +e
  gcloud scheduler jobs pause "$JOB" --project "$PROJECT" --location "$REGION" >/dev/null || { printf '%s\n' 'RESTORE_FAIL job-pause' >&2; failed=1; }
  gcloud run services remove-iam-policy-binding "$CALLBACK_SERVICE" --project "$PROJECT" --region "$REGION" --member "serviceAccount:$SCANNER_SA" --role roles/run.invoker >/dev/null || { printf '%s\n' 'RESTORE_FAIL callback-iam' >&2; failed=1; }
  gcloud storage buckets remove-iam-policy-binding "$UNSCANNED_BUCKET" --project "$PROJECT" --member "serviceAccount:$VAULT_SA" --role roles/storage.objectViewer >/dev/null || { printf '%s\n' 'RESTORE_FAIL viewer-iam' >&2; failed=1; }
  gcloud run services update "$SCANNER_SERVICE" --project "$PROJECT" --region "$SCAN_REGION" --remove-env-vars PAL_INITIAL_SCAN_CALLBACK_URL >/dev/null || { printf '%s\n' 'RESTORE_FAIL callback-env' >&2; failed=1; }
  gcloud run services update-traffic "$SCANNER_SERVICE" --project "$PROJECT" --region "$SCAN_REGION" --to-revisions "$ROLLBACK_REVISION=100" >/dev/null || { printf '%s\n' 'RESTORE_FAIL traffic' >&2; failed=1; }
  deploy_disabled >/dev/null || { printf '%s\n' 'RESTORE_FAIL disabled-deploy' >&2; failed=1; }
  if [[ "$SETUP_STARTED" == 1 && -f /home/jvpanettiere/.pal-package6-staging-retry-manifest.json ]]; then
    node "$DISABLED_WORKTREE/tools/package6-staging-synthetic-retry.mjs" cleanup || { printf '%s\n' 'RESTORE_FAIL synthetic-cleanup' >&2; failed=1; }
  fi
  node "$DISABLED_WORKTREE/tools/package6-staging-synthetic-retry.mjs" absence >/dev/null || { printf '%s\n' 'RESTORE_FAIL synthetic-absence' >&2; failed=1; }
  [[ ! -e /home/jvpanettiere/.pal-package6-staging-retry-manifest.json ]] || { printf '%s\n' 'RESTORE_FAIL manifest-present' >&2; failed=1; }
  set -e
  [[ "$(job_state)" == PAUSED ]] || { printf '%s\n' 'RESTORE_FAIL job-verify' >&2; failed=1; }
  [[ "$(traffic_state)" == "$ROLLBACK_REVISION" ]] || { printf '%s\n' 'RESTORE_FAIL traffic-verify' >&2; failed=1; }
  [[ "$(callback_state)" == absent ]] || { printf '%s\n' 'RESTORE_FAIL callback-verify' >&2; failed=1; }
  [[ "$(viewer_state)" == absent ]] || { printf '%s\n' 'RESTORE_FAIL viewer-verify' >&2; failed=1; }
  local callback_env
  if callback_env="$(scanner_callback_env_state)"; then
    [[ "$callback_env" == absent ]] || { printf '%s\n' 'RESTORE_FAIL callback-env-verify' >&2; failed=1; }
  else
    printf '%s\n' 'RESTORE_FAIL callback-env-inventory' >&2; failed=1
  fi
  local live_env live_mode live_mode_present live_id
  if live_env="$(retry_env_state)"; then
    live_mode="$(jq -r .mode <<<"$live_env")"; live_mode_present="$(jq -r .modePresent <<<"$live_env")"; live_id="$(jq -r .id <<<"$live_env")"
    [[ "$live_mode" == disabled || ( "$SYNTHETIC_DEPLOYED" == 0 && "$live_mode_present" == false ) ]] || { printf '%s\n' 'RESTORE_FAIL mode-verify' >&2; failed=1; }
    [[ -z "$live_id" ]] || { printf '%s\n' 'RESTORE_FAIL id-verify' >&2; failed=1; }
  else
    printf '%s\n' 'RESTORE_FAIL env-inventory' >&2; failed=1
  fi
  [[ "$(git -C "$DISABLED_WORKTREE" rev-parse HEAD)" == "$REVIEWED_COMMIT" ]] || { printf '%s\n' 'RESTORE_FAIL source-verify' >&2; failed=1; }
  return "$failed"
}

on_exit() {
  local original=$? rollback=0
  trap - EXIT
  restore || rollback=$?
  [[ -z "$SYNTHETIC_WORKTREE" ]] || git worktree remove --force "$SYNTHETIC_WORKTREE" >/dev/null 2>&1 || rollback=1
  [[ -z "$DISABLED_WORKTREE" ]] || git worktree remove --force "$DISABLED_WORKTREE" >/dev/null 2>&1 || rollback=1
  if (( original != 0 )); then printf '%s\n' "EXECUTION_FAILED code=$original" >&2; fi
  if (( rollback != 0 )); then printf '%s\n' 'ROLLBACK_FAILED' >&2; exit 1; fi
  exit "$original"
}

for tool in gcloud firebase git node pnpm jq sed sha256sum mktemp; do command -v "$tool" >/dev/null 2>&1 || die "required tool unavailable: $tool"; done
git cat-file -e "$REVIEWED_COMMIT^{commit}" || die 'reviewed commit unavailable'
[[ "$(sha256sum "$SCRIPT_PATH" | awk '{print $1}')" == "$REVIEWED_SCRIPT_SHA256" ]] || die 'script hash mismatch'
[[ "$(gcloud config get-value project)" == "$PROJECT" ]] || die 'wrong project'
[[ "$(job_state)" == "PAUSED" ]] || die 'retry job pre-state differs'
[[ "$(traffic_state)" == "$ROLLBACK_REVISION" ]] || die 'scanner traffic pre-state differs'
[[ "$(callback_state)" == absent ]] || die 'callback Invoker pre-state not proven absent'
[[ "$(viewer_state)" == absent ]] || die 'unscanned viewer pre-state not proven absent'
[[ "$(scanner_callback_env_state)" == absent ]] || die 'scanner callback environment pre-state not proven absent'
PRE_ENV="$(retry_env_state)" || die 'retry environment pre-state inventory failed'
PRE_MODE="$(jq -r .mode <<<"$PRE_ENV")"; PRE_MODE_PRESENT="$(jq -r .modePresent <<<"$PRE_ENV")"; PRE_ID="$(jq -r .id <<<"$PRE_ENV")"
[[ "$PRE_MODE" == disabled || "$PRE_MODE_PRESENT" == false ]] || die 'retry mode pre-state is not fail closed'
[[ -z "$PRE_ID" ]] || die 'retry authorization pre-state is not empty'

SYNTHETIC_WORKTREE="$(mktemp -d /tmp/pal-p6-retry-synthetic-XXXXXX)"; rmdir "$SYNTHETIC_WORKTREE"
DISABLED_WORKTREE="$(mktemp -d /tmp/pal-p6-retry-disabled-XXXXXX)"; rmdir "$DISABLED_WORKTREE"
git worktree add --detach "$SYNTHETIC_WORKTREE" "$REVIEWED_COMMIT" >/dev/null
git worktree add --detach "$DISABLED_WORKTREE" "$REVIEWED_COMMIT" >/dev/null
grep -qx 'PAL_INITIAL_SCAN_RETRY_MODE=disabled' "$DISABLED_WORKTREE/functions-public-intake/.env.pal-safety-hub-staging" || die 'reviewed disabled mode missing'
grep -qx 'PAL_INITIAL_SCAN_RETRY_AUTHORIZATION_ID=' "$DISABLED_WORKTREE/functions-public-intake/.env.pal-safety-hub-staging" || die 'reviewed empty ID missing'
pnpm --dir "$SYNTHETIC_WORKTREE/functions-public-intake" install --frozen-lockfile --prod
pnpm --dir "$DISABLED_WORKTREE/functions-public-intake" install --frozen-lockfile --prod
trap on_exit EXIT
sed -i 's/^PAL_INITIAL_SCAN_RETRY_MODE=.*/PAL_INITIAL_SCAN_RETRY_MODE=synthetic-exact/' "$SYNTHETIC_WORKTREE/functions-public-intake/.env.pal-safety-hub-staging"
sed -i "s/^PAL_INITIAL_SCAN_RETRY_AUTHORIZATION_ID=.*/PAL_INITIAL_SCAN_RETRY_AUTHORIZATION_ID=$AUTHORIZATION_ID/" "$SYNTHETIC_WORKTREE/functions-public-intake/.env.pal-safety-hub-staging"
(cd "$SYNTHETIC_WORKTREE" && firebase deploy --project "$PROJECT" --only functions:retryPendingInitialScansV1 --non-interactive)
[[ "$(gcloud functions describe retryPendingInitialScansV1 --gen2 --project "$PROJECT" --region "$REGION" --format='value(serviceConfig.environmentVariables.PAL_INITIAL_SCAN_RETRY_MODE)')" == synthetic-exact ]] || die 'live synthetic mode verification failed'
[[ "$(gcloud functions describe retryPendingInitialScansV1 --gen2 --project "$PROJECT" --region "$REGION" --format='value(serviceConfig.environmentVariables.PAL_INITIAL_SCAN_RETRY_AUTHORIZATION_ID)')" == "$AUTHORIZATION_ID" ]] || die 'live synthetic ID verification failed'
SYNTHETIC_DEPLOYED=1

SETUP_STARTED=1
node "$SYNTHETIC_WORKTREE/tools/package6-staging-synthetic-retry.mjs" setup
gcloud storage buckets add-iam-policy-binding "$UNSCANNED_BUCKET" --project "$PROJECT" --member "serviceAccount:$VAULT_SA" --role roles/storage.objectViewer >/dev/null
gcloud run services add-iam-policy-binding "$CALLBACK_SERVICE" --project "$PROJECT" --region "$REGION" --member "serviceAccount:$SCANNER_SA" --role roles/run.invoker >/dev/null
gcloud run services update "$SCANNER_SERVICE" --project "$PROJECT" --region "$SCAN_REGION" --image "$ACCEPTED_IMAGE" --update-env-vars "PAL_INITIAL_SCAN_CALLBACK_URL=$CALLBACK_URL" >/dev/null
ACTIVE_REVISION="$(traffic_state)"
[[ "$ACTIVE_REVISION" != "$ROLLBACK_REVISION" && "$ACTIVE_REVISION" != "$ACCEPTED_REVISION" ]] || die 'scanner callback revision was not newly created'
gcloud run revisions describe "$ACTIVE_REVISION" --project "$PROJECT" --region "$SCAN_REGION" --format='value(status.imageDigest)' | grep -Fxq "$ACCEPTED_DIGEST" || die 'scanner callback revision digest mismatch'

run_once() {
  local before after code deadline
  before="$(gcloud scheduler jobs describe "$JOB" --project "$PROJECT" --location "$REGION" --format='value(lastAttemptTime)')"
  gcloud scheduler jobs resume "$JOB" --project "$PROJECT" --location "$REGION" >/dev/null
  if ! gcloud scheduler jobs run "$JOB" --project "$PROJECT" --location "$REGION" >/dev/null; then
    gcloud scheduler jobs pause "$JOB" --project "$PROJECT" --location "$REGION" >/dev/null 2>&1
    die 'forced retry submission failed'
  fi
  gcloud scheduler jobs pause "$JOB" --project "$PROJECT" --location "$REGION" >/dev/null
  deadline=$((SECONDS + 180))
  while (( SECONDS < deadline )); do
    after="$(gcloud scheduler jobs describe "$JOB" --project "$PROJECT" --location "$REGION" --format='value(lastAttemptTime)')"
    code="$(gcloud scheduler jobs describe "$JOB" --project "$PROJECT" --location "$REGION" --format='value(status.code)')"
    [[ -n "$after" && "$after" != "$before" ]] && { [[ -z "$code" || "$code" == "0" ]] && return 0; die 'forced retry completed unsuccessfully'; }
    sleep 3
  done
  die 'forced retry result timeout'
}

run_once
node "$SYNTHETIC_WORKTREE/tools/package6-staging-synthetic-retry.mjs" verify-first
run_once
node "$SYNTHETIC_WORKTREE/tools/package6-staging-synthetic-retry.mjs" verify-second
printf '%s\n' 'OPTION_A_STAGING_RETRY_PASS'
