#!/usr/bin/env bash
# Proposed affected response checks only. No provider/transport invocation.
# Does not create offline-pass.sha256 or authorize validation/deployment.
set -uo pipefail
set -C
umask 077
[[ $# == 1 && $1 == --response-defaults-only ]] || exit 1
[[ $PWD == /home/jvpanettiere/.pal-align-response-defaults-r01 &&
   ! -L $PWD && $(stat -c '%U:%a' "$PWD") == jvpanettiere:700 ]] || exit 1
[[ $(jq --version) == jq-1.7 ]] || exit 1
[[ -f validate.sh && ! -L validate.sh &&
   $(stat -c '%U:%a:%h:%s' validate.sh) == jvpanettiere:600:1:8118 &&
   $(sha256sum validate.sh | cut -d ' ' -f1) == 826a9bcc5024acbdea2e7df706da1be8cf4c51c8a285b36f1bf4d699ac1aea2a ]] || exit 1
[[ ! -e response-defaults-evidence && ! -L response-defaults-evidence ]] || exit 1
bash -n validate.sh || exit 1
source ./validate.sh || exit 1
curl() { printf 'UNEXPECTED_TRANSPORT\n' >&2; exit 97; }
gcloud() { printf 'UNEXPECTED_CREDENTIAL_ACCESS\n' >&2; exit 98; }
mkdir -m 700 response-defaults-evidence || exit 1
ulimit -f 512 || exit 1
CHECK_ROOT=$PWD/response-defaults-evidence
jq -n '{
  name:"synthetic-service",
  template:{
    containers:[{image:"synthetic-immutable-image",env:[{name:"PAL_P6_UPLOAD_ACTIVATION_MODE",value:"disabled"}]}],
    serviceAccount:"synthetic-intended-account",
    scaling:{minInstanceCount:0,maxInstanceCount:1},
    revision:"synthetic-candidate"
  },
  traffic:[{type:"TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION",revision:"synthetic-old",percent:100}],
  buildConfig:{enableAutomaticUpdates:false}
}' > "$CHECK_ROOT/candidate.json" || exit 1
jq '{name:"synthetic-operation",done:true,response:.}' "$CHECK_ROOT/candidate.json" > "$CHECK_ROOT/explicit.json" || exit 1
jq -n '[
  {name:"explicit-defaults",pass:true,filter:"."},
  {name:"omitted-minimum",pass:true,filter:"del(.response.template.scaling.minInstanceCount)"},
  {name:"omitted-automatic-updates",pass:true,filter:"del(.response.buildConfig.enableAutomaticUpdates)"},
  {name:"both-defaults-omitted",pass:true,filter:"del(.response.template.scaling.minInstanceCount,.response.buildConfig.enableAutomaticUpdates)"},
  {name:"null-minimum",pass:false,filter:".response.template.scaling.minInstanceCount=null"},
  {name:"string-minimum",pass:false,filter:".response.template.scaling.minInstanceCount=\"0\""},
  {name:"boolean-minimum",pass:false,filter:".response.template.scaling.minInstanceCount=false"},
  {name:"nonzero-minimum",pass:false,filter:".response.template.scaling.minInstanceCount=1"},
  {name:"missing-scaling",pass:false,filter:"del(.response.template.scaling)"},
  {name:"extra-scaling-field",pass:false,filter:".response.template.scaling.unexpected=0"},
  {name:"wrong-maximum",pass:false,filter:".response.template.scaling.maxInstanceCount=2"},
  {name:"null-automatic-updates",pass:false,filter:".response.buildConfig.enableAutomaticUpdates=null"},
  {name:"string-automatic-updates",pass:false,filter:".response.buildConfig.enableAutomaticUpdates=\"false\""},
  {name:"enabled-automatic-updates",pass:false,filter:".response.buildConfig.enableAutomaticUpdates=true"},
  {name:"missing-build-config",pass:false,filter:"del(.response.buildConfig)"},
  {name:"metadata-only",pass:false,filter:".metadata=.response|del(.done,.response)"},
  {name:"unfinished",pass:false,filter:".done=false"},
  {name:"provider-error",pass:false,filter:".error={code:13,message:\"synthetic\"}"},
  {name:"wrong-account",pass:false,filter:".response.template.serviceAccount=\"other\""},
  {name:"wrong-image",pass:false,filter:".response.template.containers[0].image=\"other\""},
  {name:"enabled-upload",pass:false,filter:".response.template.containers[0].env[0].value=\"enabled\""},
  {name:"wrong-revision",pass:false,filter:".response.template.revision=\"other\""},
  {name:"latest-traffic",pass:false,filter:".response.traffic=[{type:\"TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST\",percent:100}]"}
]' > "$CHECK_ROOT/cases.json" || exit 1
[[ $(jq 'length' "$CHECK_ROOT/cases.json") == 23 ]] || exit 1
PASSED=0
for ((INDEX=0;INDEX<23;INDEX++)); do
  CASE_NAME=$(jq -er --argjson i "$INDEX" '.[$i].name' "$CHECK_ROOT/cases.json") || exit 1
  EXPECT_PASS=$(jq -r --argjson i "$INDEX" '.[$i].pass' "$CHECK_ROOT/cases.json") || exit 1
  FILTER=$(jq -er --argjson i "$INDEX" '.[$i].filter' "$CHECK_ROOT/cases.json") || exit 1
  jq "$FILTER" "$CHECK_ROOT/explicit.json" > "$CHECK_ROOT/$CASE_NAME.json" || exit 1
  RC=0
  pal_r11_response_matches "$CHECK_ROOT/candidate.json" "$CHECK_ROOT/$CASE_NAME.json" 2> "$CHECK_ROOT/$CASE_NAME.stderr" || RC=$?
  [[ $EXPECT_PASS == true && $RC == 0 || $EXPECT_PASS == false && $RC != 0 ]] || exit 1
  jq -cn --arg name "$CASE_NAME" --argjson expected "$EXPECT_PASS" --argjson rc "$RC" '{name:$name,expectedAccept:$expected,exit:$rc,status:"PASS"}' >> "$CHECK_ROOT/results.jsonl" || exit 1
  PASSED=$((PASSED+1))
done
[[ $PASSED == 23 && $(wc -l < "$CHECK_ROOT/results.jsonl") == 23 ]] || exit 1
sha256sum validate.sh defaults-offline.sh > "$CHECK_ROOT/source.sha256" || exit 1
printf '23 affected response cases PASS; no provider, credential or transport invocation\n'
