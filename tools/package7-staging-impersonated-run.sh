#!/usr/bin/env bash
set -Eeuo pipefail

PROJECT='pal-safety-hub-staging'
HUMAN='user:jvpanettiere@gmail.com'
SA='pal-staging-account-admin@pal-safety-hub-staging.iam.gserviceaccount.com'
ROLE='roles/iam.serviceAccountTokenCreator'
HARNESS_SHA='32fba4ba78b39410c805e85a7b6d65dc933a14deda2b0a9330eb19c6f5260307'
POLICY_SHA='608c4189f61dec4e072ae7f882154a17940658bcce116d6ee64faaae92ec58e7'
WORKFLOW_SHA='dc7fd86bf53bd69f3d19f62716de2e0db89467489c1e20cc269ed1bfae81f4b2'
ACCESS_SHA='60f24b245f9bb39a537eca253f6396345d1bba6ff271a9731c067bbc8f654e1f'
INDEX_SHA='ceffbb1a3b304cc6c695bf2f2d8a753a36d1e9fbcfa7d71b9d1a8505d92b3a17'
OBSERVABILITY_SHA='7d60d811fcab070d542413cb1c8e3b9e8607c8c6d49cf6e41a88532e2f248a2f'
ADAPTER_SHA='7bed3229730049d70027680b70b4b760bec95edf8670d207e7d1016bb7cfea5d'
umask 077
TMP_RESULT="$(mktemp /tmp/pal-p7-auth-preflight-XXXXXX.json)"
GRANT_ATTEMPTED=0
MUTATION_STARTED=0
BEFORE_CANON=''
AFTER_CANON=''
EXPOSURE_DEADLINE=0

bounded_error() { printf '%s\n' "$1" | tr '\r\n' ' ' | cut -c1-180 >&2; }
run_timed() { timeout --signal=TERM 30s "$@"; }
run_before_deadline() {
  local remaining=$((EXPOSURE_DEADLINE - SECONDS))
  (( remaining > 0 )) || return 124
  timeout --signal=TERM "${remaining}s" "$@"
  local status=$?
  (( SECONDS < EXPOSURE_DEADLINE )) || return 124
  return "$status"
}
sa_policy() { run_timed gcloud iam service-accounts get-iam-policy "$SA" --project="$PROJECT" --format=json; }
sa_policy_before_deadline() {
  run_before_deadline gcloud iam service-accounts get-iam-policy "$SA" --project="$PROJECT" --format=json
}
member_present() {
  local policy="$1"
  jq -e --arg member "$HUMAN" --arg role "$ROLE" \
    '[.bindings[]? | select(.role == $role) | .members[]?] | index($member) != null' <<<"$policy" >/dev/null
}
canonical_policy() {
  jq -Sc '[.bindings[]? | {role, members: ((.members // []) | sort), condition: (.condition // null)}]
    | sort_by(.role, (.condition | tostring), (.members | join(",")))' <<<"$1"
}
verify_zero_keys() {
  test "$(gcloud iam service-accounts keys list --iam-account="$SA" --project="$PROJECT" \
    --managed-by=user --format='value(name)' | sed '/^$/d' | wc -l | tr -d ' ')" = 0
}
verify_runtime_roles() {
  local roles
  roles="$(gcloud projects get-iam-policy "$PROJECT" --flatten='bindings[].members' \
    --filter="bindings.members:serviceAccount:$SA" --format='value(bindings.role)' | sort -u)"
  test "$roles" = $'roles/datastore.user\nroles/firebaseauth.admin\nroles/logging.logWriter'
}
verify_zero_keys_timed() {
  local keys
  keys="$(run_timed gcloud iam service-accounts keys list --iam-account="$SA" \
    --project="$PROJECT" --managed-by=user --format='value(name)')"
  test "$(sed '/^$/d' <<<"$keys" | wc -l | tr -d ' ')" = 0
}
verify_runtime_roles_timed() {
  local roles
  roles="$(run_timed gcloud projects get-iam-policy "$PROJECT" --flatten='bindings[].members' \
    --filter="bindings.members:serviceAccount:$SA" --format='value(bindings.role)')"
  test "$(sort -u <<<"$roles")" = $'roles/datastore.user\nroles/firebaseauth.admin\nroles/logging.logWriter'
}
verify_zero_keys_before_deadline() {
  local keys
  keys="$(run_before_deadline gcloud iam service-accounts keys list --iam-account="$SA" \
    --project="$PROJECT" --managed-by=user --format='value(name)')"
  (( SECONDS < EXPOSURE_DEADLINE )) || return 124
  test "$(sed '/^$/d' <<<"$keys" | wc -l | tr -d ' ')" = 0
}
verify_runtime_roles_before_deadline() {
  local roles
  roles="$(run_before_deadline gcloud projects get-iam-policy "$PROJECT" --flatten='bindings[].members' \
    --filter="bindings.members:serviceAccount:$SA" --format='value(bindings.role)')"
  (( SECONDS < EXPOSURE_DEADLINE )) || return 124
  test "$(sort -u <<<"$roles")" = $'roles/datastore.user\nroles/firebaseauth.admin\nroles/logging.logWriter'
}
restore_iam_state() {
  local restore_failed=0
  set +e
  if [[ "$GRANT_ATTEMPTED" == 1 ]]; then
    run_timed gcloud iam service-accounts remove-iam-policy-binding "$SA" --project="$PROJECT" \
      --member="$HUMAN" --role="$ROLE" --quiet >/dev/null || restore_failed=1
  fi
  local after
  after="$(sa_policy 2>/dev/null)" || restore_failed=1
  if [[ -n "$after" ]] && member_present "$after"; then restore_failed=1; fi
  local after_canon=''
  if [[ -n "$after" ]]; then after_canon="$(canonical_policy "$after" 2>/dev/null)" || restore_failed=1; fi
  if [[ -z "$BEFORE_CANON" || "$after_canon" != "$BEFORE_CANON" ]]; then restore_failed=1; fi
  verify_zero_keys_timed || restore_failed=1
  verify_runtime_roles_timed || restore_failed=1
  set -e
  return "$restore_failed"
}
restore() {
  local original_status=$?
  local restore_failed=0
  set +e
  if [[ "$MUTATION_STARTED" == 1 ]]; then
    restore_iam_state || restore_failed=1
  fi
  rm -f -- "$TMP_RESULT" || restore_failed=1
  trap - EXIT
  if [[ "$restore_failed" != 0 ]]; then bounded_error 'ROLLBACK_FAILED: temporary impersonation cleanup'; exit 97; fi
  exit "$original_status"
}
trap restore EXIT

for tool in gcloud jq curl node sha256sum timeout; do command -v "$tool" >/dev/null || { bounded_error "Missing tool: $tool"; exit 2; }; done
test "$(gcloud config get-value account 2>/dev/null)" = 'jvpanettiere@gmail.com'
test "$(gcloud config get-value project 2>/dev/null)" = "$PROJECT"
test "$(gcloud iam service-accounts describe "$SA" --project="$PROJECT" --format='value(email)')" = "$SA"
verify_zero_keys
verify_runtime_roles
test "$(sha256sum tools/package7-staging-synthetic.mjs | cut -d' ' -f1)" = "$HARNESS_SHA"
test "$(sha256sum tools/package7-staging-harness-policy.js | cut -d' ' -f1)" = "$POLICY_SHA"
test "$(sha256sum functions-account-admin/account-admin-workflow.js | cut -d' ' -f1)" = "$WORKFLOW_SHA"
test "$(sha256sum functions-account-admin/account-access-policy.js | cut -d' ' -f1)" = "$ACCESS_SHA"
test "$(sha256sum functions-account-admin/index.js | cut -d' ' -f1)" = "$INDEX_SHA"
test "$(sha256sum functions-account-admin/account-admin-observability.js | cut -d' ' -f1)" = "$OBSERVABILITY_SHA"
test "$(sha256sum functions-account-admin/account-admin-transaction-adapter.js | cut -d' ' -f1)" = "$ADAPTER_SHA"

BEFORE="$(sa_policy)"
jq -e . >/dev/null <<<"$BEFORE"
BEFORE_CANON="$(canonical_policy "$BEFORE")"
if member_present "$BEFORE"; then bounded_error 'Temporary Token Creator binding was not absent'; exit 3; fi

MUTATION_STARTED=1
GRANT_ATTEMPTED=1
EXPOSURE_DEADLINE=$((SECONDS + 300))
run_before_deadline gcloud iam service-accounts add-iam-policy-binding "$SA" --project="$PROJECT" \
  --member="$HUMAN" --role="$ROLE" --quiet >/dev/null
AFTER="$(sa_policy_before_deadline)"
jq -e . >/dev/null <<<"$AFTER"
member_present "$AFTER" || { bounded_error 'Temporary Token Creator binding did not appear'; exit 4; }
AFTER_CANON="$(canonical_policy "$AFTER")"

PREFLIGHT_EMAIL="pal-synthetic-p7-staging-impersonation-$(date +%s)-$RANDOM@example.invalid"
AUTH_TOKEN=''
TOKEN_READY=0
for attempt in $(seq 1 17); do
  (( SECONDS < EXPOSURE_DEADLINE )) || { bounded_error 'Token impersonation deadline expired'; exit 5; }
  CURRENT_POLICY="$(sa_policy_before_deadline)"
  jq -e . >/dev/null <<<"$CURRENT_POLICY"
  member_present "$CURRENT_POLICY" || { bounded_error 'Temporary Token Creator binding disappeared'; exit 5; }
  test "$(canonical_policy "$CURRENT_POLICY")" = "$AFTER_CANON" || {
    bounded_error 'Temporary service-account policy drifted'; exit 5;
  }
  verify_zero_keys_before_deadline
  verify_runtime_roles_before_deadline
  if AUTH_TOKEN="$(run_before_deadline gcloud auth print-access-token --impersonate-service-account="$SA" \
    --project="$PROJECT" 2>/dev/null)"; then
    test -n "$AUTH_TOKEN"
    TOKEN_READY=1
    break
  fi
  unset AUTH_TOKEN
  if [[ "$attempt" != 17 ]]; then
    remaining=$((EXPOSURE_DEADLINE - SECONDS))
    (( remaining > 0 )) || { bounded_error 'Token impersonation deadline expired'; exit 5; }
    sleep_for=15
    (( remaining < sleep_for )) && sleep_for=$remaining
    sleep "$sleep_for"
    (( SECONDS < EXPOSURE_DEADLINE )) || { bounded_error 'Token impersonation deadline expired'; exit 5; }
  fi
done
if [[ "$TOKEN_READY" != 1 ]]; then bounded_error 'Token impersonation propagation timeout'; exit 5; fi
if ! restore_iam_state; then bounded_error 'ROLLBACK_FAILED: pre-harness IAM restoration'; exit 97; fi
GRANT_ATTEMPTED=0
MUTATION_STARTED=0
printf '%s' "$AUTH_TOKEN" | node -e '
  const fs = require("fs");
  const token = fs.readFileSync(0, "utf8").trim();
  fetch(process.argv[1], { method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ email: [process.argv[2]] }) }).then(async response => {
      if (!response.ok) throw new Error(`Auth preflight ${response.status}`);
      process.stdout.write(JSON.stringify(await response.json()));
    }).catch(error => { process.stderr.write(String(error.message).slice(0, 120)); process.exit(1); });
' "https://identitytoolkit.googleapis.com/v1/projects/$PROJECT/accounts:lookup" "$PREFLIGHT_EMAIL" >"$TMP_RESULT"
jq -e '((.users // []) | length) == 0' "$TMP_RESULT" >/dev/null

printf '%s' "$AUTH_TOKEN" | node tools/package7-staging-synthetic.mjs \
  --confirm-package7-staging-synthetic --confirm-package7-under-1-dollar
unset AUTH_TOKEN
