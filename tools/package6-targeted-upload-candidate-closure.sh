#!/usr/bin/env bash
# Prepared ALIGN-R21: read-only acceptance of the existing R20 candidate.
# This file cannot issue a deployment or traffic-restoration request.
set +x
set -uo pipefail
set -C
umask 077
[[ $# == 1 && $1 == --approved-read-only-r21 && $PWD == /home/jvpanettiere/.pal-align-candidate-closure-r21 ]] || exit 1
[[ ! -L $PWD && $(stat -c '%U:%a' "$PWD") == jvpanettiere:700 && ! -e evidence && ! -L evidence ]] || exit 1
for file in validate.sh release.sh post-state-offline.sh post-state-pass.sha256; do
  [[ -f $file && ! -L $file && $(stat -c '%U:%a:%h' "$file") == jvpanettiere:600:1 ]] || exit 1
done
[[ $(wc -l < post-state-pass.sha256) == 2 && $(cut -c 67- post-state-pass.sha256) == $'release.sh\npost-state-offline.sh' ]] || exit 1
sha256sum --check --status post-state-pass.sha256 || exit 1
source ./validate.sh || exit 1
source ./release.sh || exit 1
pal_release_init
ROOT=/home/jvpanettiere/.pal-align-candidate-closure-r21
EVIDENCE="$ROOT/evidence"
RETAINED=/home/jvpanettiere/.pal-align-candidate-release-r01/release-evidence
CANDIDATE="$RETAINED/candidate.json"
DEADLINE=$((SECONDS+150))
PRIMARY=RETAINED_EVIDENCE_CHECK
CLOSURE=NO_MUTATION_AUTHORITY
mkdir -m 700 "$EVIDENCE" || exit 1
finish() {
  local rc=$1
  trap - EXIT INT TERM
  TOKEN=''; unset TOKEN
  jq -n --arg primary "$PRIMARY" --arg closure "$CLOSURE" --argjson requests "$REQUESTS" '{id:"ALIGN-R21",primary:$primary,closure:$closure,requests:$requests,updates:0,appRequests:0,r20OriginalExit:1,r20ResultRewritten:false,activation:false,cleanup:false}' > "$EVIDENCE/result.json" || rc=1
  [[ $PRIMARY == EXISTING_DISABLED_CANDIDATE_QUALIFIED && $REQUESTS == 2 ]] || rc=1
  printf 'ALIGN_R21 PRIMARY=%s REQUESTS=%s EXIT=%s\n' "$PRIMARY" "$REQUESTS" "$rc"
  exit "$rc"
}
trap 'finish $?' EXIT
trap 'PRIMARY=INTERRUPTED; exit 1' INT TERM
ulimit -f 512 || exit 1
# Replace only dispatch admission; reuse the bounded curl transport. The old
# update/restoration methods cannot pass this two-GET allowlist.
pal_release_admit() {
  local phase=$1 method=$2 url=$3 body=${4:-}
  [[ -z $body ]] && (( REQUESTS < 2 && SECONDS < DEADLINE )) || return 1
  case "$REQUESTS:$phase:$method:$url" in
    "0:candidate:GET:$API/revisions/$REVISION"|"1:observe:GET:$API") ;;
    *) return 1;;
  esac
  REQUESTS=$((REQUESTS+1))
  jq -cn --arg phase "$phase" --arg method "$method" --arg target "$url" --argjson sequence "$REQUESTS" '{phase:$phase,method:$method,target:$target,sequence:$sequence}' >> "$EVIDENCE/requests.jsonl" || return 1
  RESPONSE="$EVIDENCE/response-$REQUESTS.json"
  [[ ! -e $RESPONSE && ! -L $RESPONSE ]]
}
check_pin() {
  [[ -f $1 && ! -L $1 && $(stat -c '%U:%a:%h:%s' "$1") == "jvpanettiere:600:1:$2" && $(sha256sum "$1" | cut -d ' ' -f1) == "$3" ]]
}
[[ -d $RETAINED && ! -L $RETAINED && $(stat -c '%U:%a' "$RETAINED") == jvpanettiere:700 ]] || exit 1
check_pin "$BASELINE" 7222 54952eb1a5614320067203019b78e3d4c52e486ba159780cd7d63620a6d351fa || exit 1
check_pin "$CANDIDATE" 3736 5f41f6210edb3055a9df518df90c3df58ab623624502461e7989e3aec59b7fda || exit 1
check_pin "$RETAINED/response-5.json" 14824 67d1f71910344982593ca073ac5a0ecc89f20fc0a9cdc7709c3aa0616d890ffa || exit 1
check_pin "$RETAINED/response-6.json" 5207 6463844ac6116cabd63eb2ddcc9aeb1d6360652bc045dc7635a3e19108c71ea5 || exit 1
check_pin "$RETAINED/response-7.json" 6925 3f28cad5c1aa83cc742c51d645aedfb3467252352a6aa74c61d569f9b3255ea8 || exit 1
jq -e '.name=="projects/pal-safety-hub-staging/locations/us-central1/operations/b753ef7a-38ee-4ba2-adc3-c8de00523f72" and .done==true and .response["@type"]=="type.googleapis.com/google.cloud.run.v2.Service" and (.error//null)==null' "$RETAINED/response-5.json" >/dev/null || exit 1
pal_r11_response_matches "$CANDIDATE" "$RETAINED/response-5.json" || exit 1
pal_release_config_matches "$RETAINED/response-7.json" && pal_release_final_state_matches "$RETAINED/response-7.json" && pal_release_old_traffic "$RETAINED/response-7.json" || exit 1
[[ $(cat /usr/lib/google-cloud-sdk/VERSION) == 592.0.0 && $(jq --version) == jq-1.7 && $(curl --version | head -n1) == 'curl 8.5.0 '* ]] || exit 1
PRIMARY=EXISTING_ACCOUNT_CHECK
timeout -k 5s 30s gcloud auth list --filter=status:ACTIVE --format='value(account)' > "$EVIDENCE/account.txt" 2> "$EVIDENCE/account-error.txt" || exit 1
[[ $(cat "$EVIDENCE/account.txt") == jvpanettiere@gmail.com ]] || exit 1
TOKEN=$(timeout -k 5s 30s gcloud auth print-access-token --account=jvpanettiere@gmail.com 2> "$EVIDENCE/token-error.txt") || exit 1
[[ -n $TOKEN && ${#TOKEN} -le 8192 && $TOKEN != *$'\n'* && $TOKEN != *$'\r'* && $TOKEN != *'"'* && $TOKEN != *'\'* ]] || exit 1
PRIMARY=CANDIDATE_READBACK
pal_release_http candidate GET "$API/revisions/$REVISION" || exit 1
jq -en --slurpfile a "$RETAINED/response-6.json" --slurpfile b "$RESPONSE" '$a[0]==$b[0]' >/dev/null || exit 1
PRIMARY=SERVICE_READBACK
pal_release_http observe GET "$API" || exit 1
jq -en --slurpfile a "$RETAINED/response-7.json" --slurpfile b "$RESPONSE" '$a[0]==$b[0]' >/dev/null || exit 1
pal_release_config_matches "$RESPONSE" && pal_release_final_state_matches "$RESPONSE" && pal_release_old_traffic "$RESPONSE" || exit 1
PRIMARY=EXISTING_DISABLED_CANDIDATE_QUALIFIED
