import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
const source=readFileSync(new URL('../tools/package8-cvd-metadata-check.sh',import.meta.url),'utf8');
const filter=source.match(/^filter='(.*)'$/m)[1];
const jq=process.env.PAL_P8_JQ || 'jq';
const available=spawnSync(jq,['--version']).status===0;
const baseline={name:'projects/pal-safety-hub-staging/locations/us-east1/jobs/pal-staging-cvd-update',state:'ENABLED',schedule:'0 */4 * * *',timeZone:'Etc/UTC',httpTarget:{uri:'https://us-east1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/pal-safety-hub-staging/jobs/pal-staging-cvd-update:run',httpMethod:'POST',oauthToken:{serviceAccountEmail:'pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com',scope:'https://www.googleapis.com/auth/cloud-platform'}}};
const expected='NAME_OK|ENABLED|CADENCE_OK|ETC_UTC|TARGET_V1|POST|IDENTITY_OK|SCOPE_OK|NO_OIDC|BODY_ABSENT';
test('CVD probe is one exact metadata command with bounded output and no writes',()=>{
  assert.equal((source.match(/gcloud scheduler jobs describe/g)||[]).length,1);
  assert.match(source,/--project=pal-safety-hub-staging --location=us-east1 --format=json/);
  assert.match(source,/60s gcloud/);assert.match(source,/head -c 65537/);assert.match(source,/head -c 257/);
  assert.doesNotMatch(source,/\b(?:rm|mkdir|chmod|curl|wget|firebase)\b/);
});
const cases=[
  ['baseline',v=>v,expected],
  ['paused',v=>({...v,state:'PAUSED'}),expected.replace('ENABLED','PAUSED')],
  ['UTC',v=>({...v,timeZone:'UTC'}),expected.replace('ETC_UTC','UTC')],
  ['scope default',v=>{delete v.httpTarget.oauthToken.scope;return v},expected.replace('SCOPE_OK','SCOPE_DEFAULT')],
  ['wrong target',v=>{v.httpTarget.uri+='?secret@example.invalid';return v},expected.replace('TARGET_V1','TARGET_OTHER')],
  ['wrong identity',v=>{v.httpTarget.oauthToken.serviceAccountEmail='secret@example.invalid';return v},expected.replace('IDENTITY_OK','IDENTITY_OTHER')],
  ['OIDC',v=>{v.httpTarget.oidcToken={};return v},expected.replace('NO_OIDC','OIDC_PRESENT')],
  ['body',v=>{v.httpTarget.body='e30=';return v},expected.replace('BODY_ABSENT','BODY_JSON_EMPTY')],
  ['v2',v=>{v.httpTarget.uri='https://run.googleapis.com/v2/projects/pal-safety-hub-staging/locations/us-east1/jobs/pal-staging-cvd-update:run';return v},expected.replace('TARGET_V1','TARGET_V2')],
  ['missing state',v=>{delete v.state;return v},null],
  ['wrong type',v=>({...v,state:42}),null],
];
for(const [name,modify,wanted] of cases) test(`real jq CVD metadata ${name}`,{skip:!available?'Set PAL_P8_JQ to a verified jq executable':false},()=>{
  const r=spawnSync(jq,['-sr',filter],{input:JSON.stringify(modify(structuredClone(baseline))),encoding:'utf8'});
  if(wanted===null){assert.notEqual(r.status,0);assert.equal(r.stdout,'');}
  else {assert.equal(r.status,0,r.stderr);assert.equal(r.stdout.trim(),wanted);assert.equal(r.stderr,'');assert.doesNotMatch(r.stdout,/secret@example/);}
});
for(const input of ['{} {}','[]','{"state":']) test('real jq rejects malformed or multiple records '+input,{skip:!available},()=>{
  const r=spawnSync(jq,['-sr',filter],{input,encoding:'utf8'});assert.notEqual(r.status,0);assert.equal(r.stdout,'');
});
