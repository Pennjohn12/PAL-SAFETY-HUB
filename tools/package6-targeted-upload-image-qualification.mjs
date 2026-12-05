// Source-only preparation for ALIGN-R08. No SDK, Docker, shell or network call.
// Reuse the reviewed build observer/cancellation contract; keep R05 immutable.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {buildTargetedUploadSourceArchive} from './package6-targeted-upload-source-archive.mjs';

const sha = value => createHash('sha256').update(value).digest('hex');
export const IMAGE = 'us-central1-docker.pkg.dev/pal-safety-hub-staging/pal-reviewed-releases/pal-p6-targeted-upload@sha256:53e96da27ebc3eccdd653ffcb08c3b0f1ad063cb89dc1ad6d515c26bf88ef5f9';
const docker = 'gcr.io/cloud-builders/docker@sha256:dccbdf9b7877dc1b66427d769a55fe9d82c21655a88301e5eba3d0754c76d146';
const root = '/home/jvpanettiere/.pal-align-r08';
const textFile = name => readFileSync(new URL(name, import.meta.url), 'utf8').replaceAll('\r\n', '\n');
function replaceOnce(text, before, after) {
  if (text.split(before).length !== 2) throw Error('P6_IMAGE_QUALIFICATION_SOURCE_MISMATCH');
  // Literal shell text can contain $'...'; String replacement expansion would
  // splice the remainder of the template into that quoted filename manifest.
  return text.replace(before, () => after);
}
function replaceFunction(text, name, replacement) {
  const start = text.indexOf(`\n${name}() {`);
  const end = text.indexOf('\n}\n', start);
  if (start < 0 || end < start) throw Error('P6_IMAGE_QUALIFICATION_FUNCTION_MISMATCH');
  return text.slice(0, start) + '\n' + replacement.trim() + text.slice(end + 2);
}

export function prepareImageQualification() {
  const {manifest} = buildTargetedUploadSourceArchive();
  if (manifest.gzip.sha256 !== '37976d7478c829adbe8c2bcef3edf8003d02ede5a3c5c77f6f77583c862d35b9') throw Error('P6_IMAGE_SOURCE_CHANGED');
  const probe = textFile('./package6-targeted-upload-image-probe.cjs');
  const expected = {image: IMAGE, files: manifest.files, node: 'v22.23.5',
    dependencies: {'firebase-admin':'13.10.0','firebase-functions':'6.6.0','@google-cloud/functions-framework':'5.0.5'}};
  const worker = textFile('./package6-targeted-upload-image-worker.sh')
    .replace('__PAL_IMAGE__', IMAGE)
    .replace('__PAL_PROBE_BASE64__', Buffer.from(probe).toString('base64'))
    .replace('__PAL_EXPECTED_BASE64__', Buffer.from(JSON.stringify(expected)).toString('base64'));
  // Cloud Build also interprets dollar substitutions. Keep its submitted script
  // free of dollar expressions; decode the exact worker as data before Bash.
  const script = '#!/usr/bin/env bash\nset -euo pipefail\nset -C\numask 077\n' +
    `printf '%s' '${Buffer.from(worker).toString('base64')}' | base64 -d > /workspace/pal-r08-worker.sh\n` +
    'bash --noprofile --norc /workspace/pal-r08-worker.sh\n';
  const configuration = {steps:[{id:'qualify-existing-image',name:docker,script}],
    serviceAccount:'projects/pal-safety-hub-staging/serviceAccounts/pal-staging-p6-build@pal-safety-hub-staging.iam.gserviceaccount.com',
    timeout:'600s',queueTtl:'300s',options:{logging:'CLOUD_LOGGING_ONLY'},
    tags:['pal-align-r08','image-53e96da27ebc3ecc']};
  const configBytes = Buffer.from(JSON.stringify(configuration,null,2)+'\n');
  const plan = {id:'ALIGN-R08',root,project:'pal-safety-hub-staging',projectNumber:'353920863212',
    account:'jvpanettiere@gmail.com',image:IMAGE,configSha256:sha(configBytes),configBytes:configBytes.length};
  let supervisor = textFile('./package6-targeted-upload-build-supervisor.sh');
  supervisor = replaceOnce(supervisor, '__PAL_BUILD_PLAN_BASE64__', Buffer.from(JSON.stringify(plan)).toString('base64'));
  supervisor = replaceFunction(supervisor, 'pal_initialize', `pal_initialize() {
  PLAN=$(printf '%s' "$PAL_PLAN_B64" | base64 -d) || return 1
  ROOT=$(jq -er .root <<<"$PLAN"); PROJECT=$(jq -er .project <<<"$PLAN"); ACCOUNT=$(jq -er .account <<<"$PLAN")
  EXPECTED=$(cat "$ROOT/build.json") || return 1
  EVIDENCE="$ROOT/evidence"; REQUESTS=0; UPLOADS=0; CREATES=0; CANCELS=0
  OWNED_ID=''; GENERATION=''; TERMINAL=false; PRIMARY='NOT_STARTED'; CLOSURE='NO_BUILD_CREATED'
  TOKEN=''; HTTP=''; RESPONSE=''; START=$SECONDS; DEADLINE=$((SECONDS+1500))
}`);
  supervisor = replaceFunction(supervisor, 'pal_object_ok', 'pal_object_ok() { return 1; }');
  supervisor = replaceFunction(supervisor, 'pal_build_ok', `pal_build_ok() {
  jq -e --argjson p "$PLAN" --argjson cfg "$EXPECTED" --arg id "$OWNED_ID" '
    (.id|type)=="string" and (.id|test("^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$")) and
    ($id=="" or .id==$id) and .projectId==$p.project and
    (.name==("projects/"+$p.project+"/locations/us-central1/builds/"+.id) or
     .name==("projects/"+$p.projectNumber+"/locations/us-central1/builds/"+.id)) and
    ((.source//{})|length)==0 and ((.images//[])|length)==0 and
    .serviceAccount==$cfg.serviceAccount and .tags==$cfg.tags and .timeout==$cfg.timeout and .queueTtl==$cfg.queueTtl and
    [.steps[]|{id,name,script}]==$cfg.steps and
    ([.steps[]|(.args//[]),(.env//[]),(.secretEnv//[]),(.volumes//[]),(.allowExitCodes//[])]|all(length==0)) and
    ([.steps[]|.entrypoint//""]|all(.=="")) and ([.steps[]|.allowFailure//false]|all(.==false)) and
    .options.logging==$cfg.options.logging and ((.options.env//[])|length)==0 and
    ((.options.secretEnv//[])|length)==0 and ((.secrets//[])|length)==0 and
    (.availableSecrets//null)==null and ((.dependencies//[])|length)==0
  ' "$RESPONSE" >/dev/null
}`);
  supervisor = replaceFunction(supervisor, 'pal_success_ok', `pal_success_ok() {
  jq -e '(.steps|length)==1 and .steps[0].status=="SUCCESS" and
    ((.results.images//[])|length)==0' "$RESPONSE" >/dev/null
}`);
  const priorRun = supervisor.slice(supervisor.indexOf('\npal_run() {'), supervisor.indexOf('\npal_close() {'));
  const startAt = priorRun.indexOf("  PRIMARY='BUILD_CREATE_OUTCOME_UNCONFIRMED'");
  if(startAt < 0) throw Error('P6_IMAGE_RUN_MISMATCH');
  let run = 'pal_run() {\n  local body="$ROOT/build.json" i\n' + priorRun.slice(startAt);
  run = run.replace('i<50', 'i<40').replace("PRIMARY='BUILD_PROVENANCE_MISMATCH'", "PRIMARY='IMAGE_QUALIFICATION_NOT_CONFIRMED'");
  run = replaceOnce(run, "      PRIMARY='BUILD_SUCCEEDED_NOT_DEPLOYED'; return 0", "      PRIMARY='IMAGE_EVIDENCE_UNCONFIRMED'; pal_logs || return 1\n      PRIMARY='BUILD_SUCCEEDED_NOT_DEPLOYED'; return 0");
  supervisor = replaceFunction(supervisor, 'pal_run', run);
  const logs = `pal_logs() {
  local body="$EVIDENCE/log-request.json" filter
  sleep 10
  filter="resource.type=\\\"build\\\" AND resource.labels.project_id=\\\"$PROJECT\\\" AND resource.labels.build_id=\\\"$OWNED_ID\\\" AND logName=\\\"projects/$PROJECT/logs/cloudbuild\\\""
  jq -n --arg project "$PROJECT" --arg filter "$filter" '{resourceNames:["projects/"+$project],filter:$filter,orderBy:"timestamp asc",pageSize:500}' > "$body" || return 1
  pal_http qualification-logs POST 'https://logging.googleapis.com/v2/entries:list' "$body" || return 1
  [[ "$HTTP" == 200 ]] || return 1
  jq -e --arg p "$PROJECT" --arg id "$OWNED_ID" '
    ((.entries//[])|length)<=500 and (.nextPageToken//"")=="" and
    all(.entries[]?; .resource.type=="build" and .resource.labels.project_id==$p and .resource.labels.build_id==$id and
      .logName==("projects/"+$p+"/logs/cloudbuild") and ((.textPayload//"")|length)<=16384) and
    any(.entries[]?; (.textPayload//""|contains("\\\"disabledUploadDenied\\\":true"))) and
    any(.entries[]?; (.textPayload//""|contains("PAL_R08_WORKER PRIMARY=QUALIFIED CLOSURE=OWNED_CONTAINER_STOPPED")))
  ' "$RESPONSE" >/dev/null || return 1
  jq '[.entries[]?|{timestamp,severity,message:(.textPayload//"")}|
    .message |= (if test("(?i)(bearer |access_token|refresh_token|authorization:|private key|x-goog-signature)") then "[REDACTED]" else . end)]' "$RESPONSE" > "$EVIDENCE/qualification-messages.json"
}
`;
  supervisor = supervisor.replace('\npal_close() {', '\n'+logs+'\npal_close() {');
  supervisor = replaceOnce(supervisor, 'https://storage.googleapis.com/*|https://cloudbuild.googleapis.com/*|https://artifactregistry.googleapis.com/*', 'https://cloudbuild.googleapis.com/v1/projects/pal-safety-hub-staging/locations/us-central1/builds*|https://logging.googleapis.com/v2/entries:list');
  supervisor = replaceOnce(supervisor, 'REQUESTS < 62', 'REQUESTS < 49');
  supervisor = supervisor.replaceAll('--approve-align-r05','--approve-align-r08').replaceAll('/home/jvpanettiere/.pal-align-r05',root).replaceAll('ALIGN-R05','ALIGN-R08');
  supervisor = replaceOnce(supervisor, 'for name in source.tar.gz build.json candidate-build.sh offline-check.sh;', 'for name in build.json candidate-build.sh offline-check.sh;');
  supervisor = supervisor.replace(/^  \[\[ "\$\(wc -c < "\$ROOT\/source.tar.gz"\).*\n/m,'')
    .replace(/^  digest=\$\(sha256sum "\$ROOT\/source.tar.gz"\).*\n/m,'')
    .replace(/^  SOURCE_SHA_B64=\$\(jq -er .source.sha256Base64.*\n/m,'');
  supervisor = replaceOnce(supervisor, '" == 4 ]]', '" == 3 ]]');
  supervisor = replaceOnce(supervisor, "$'source.tar.gz\\nbuild.json\\ncandidate-build.sh\\noffline-check.sh'", "$'build.json\\ncandidate-build.sh\\noffline-check.sh'");
  const files = [
    {name:'build.json',bytes:configBytes}, {name:'candidate-build.sh',bytes:Buffer.from(supervisor)},
    {name:'offline-check.sh',bytes:Buffer.from(textFile('./package6-targeted-upload-image-offline.sh'))}
  ].map(f=>({...f,sha256:sha(f.bytes)}));
  return {state:'PREPARED_UNRUN_REQUIRES_ALIGN_R08_APPROVAL',executionApproved:false,deploymentReady:false,
    plan,configuration,files,expected,probe,worker,
    qualificationInvocation:`(cd '${root}' && timeout -k 5s 90s env -u BASH_ENV -u ENV bash --noprofile --norc '${root}/offline-check.sh' --offline-only)`,
    invocation:`(cd '${root}' && timeout -k 10s 1530s env -u BASH_ENV -u ENV bash --noprofile --norc '${root}/candidate-build.sh' --approve-align-r08)`};
}
