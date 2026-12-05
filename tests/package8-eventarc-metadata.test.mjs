import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
const source=readFileSync(new URL('../tools/package8-eventarc-metadata-check.sh',import.meta.url),'utf8');
const filter=source.match(/^filter='(.*)'$/m)[1];
const jq=process.env.PAL_P8_JQ||'jq';
const available=spawnSync(jq,['--version']).status===0;
const base={name:'projects/pal-safety-hub-staging/locations/us-east1/triggers/pal-staging-malware-scan',serviceAccount:'pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com',destination:{cloudRun:{service:'pal-staging-malware-scanner',region:'us-east1'}},eventFilters:[{attribute:'bucket',value:'pal-safety-hub-staging-clamav-unscanned'},{attribute:'type',value:'google.cloud.storage.object.v1.finalized'}]};
const expected='NAME_OK|IDENTITY_OK|SERVICE_OK|REGION_OK|PATH_ABSENT|FILTERS_ARRAY_EXACT|OPERATORS_ABSENT|CONTENT_ABSENT';
const cases=[['baseline',v=>v,expected],['reordered',v=>{v.eventFilters.reverse();return v},expected],['duplicate',v=>{v.eventFilters.push(v.eventFilters[0]);return v},expected.replace('ARRAY_EXACT','OTHER')],['wrong bucket',v=>{v.eventFilters[0].value='secret@example.invalid';return v},expected.replace('ARRAY_EXACT','OTHER')],['operator',v=>{v.eventFilters[0].operator='match-path-pattern';return v},expected.replace('OPERATORS_ABSENT','OPERATORS_OTHER')],['empty operator',v=>{v.eventFilters[0].operator='';return v},expected.replace('OPERATORS_ABSENT','OPERATORS_EMPTY')],['null operator',v=>{v.eventFilters[0].operator=null;return v},expected.replace('OPERATORS_ABSENT','OPERATORS_MALFORMED')],['root path',v=>{v.destination.cloudRun.path='/';return v},expected.replace('PATH_ABSENT','PATH_ROOT')],['json',v=>({...v,eventDataContentType:'application/json'}),expected.replace('CONTENT_ABSENT','CONTENT_JSON')],['legacy map',v=>({...v,eventFilters:{bucket:base.eventFilters[0].value,type:base.eventFilters[1].value}}),expected.replace('ARRAY_EXACT','MAP_EXACT').replace('OPERATORS_ABSENT','OPERATORS_NA')],['malformed filters',v=>({...v,eventFilters:[null]}),expected.replace('ARRAY_EXACT','MALFORMED').replace('OPERATORS_ABSENT','OPERATORS_MALFORMED')],['missing name',v=>{delete v.name;return v},null],['wrong name type',v=>({...v,name:42}),null]];
for(const [name,change,wanted] of cases)test('Eventarc real jq '+name,{skip:!available},()=>{
 const r=spawnSync(jq,['-sr',filter],{input:JSON.stringify(change(structuredClone(base))),encoding:'utf8'});
 if(wanted===null){assert.notEqual(r.status,0);assert.equal(r.stdout,'');}else{assert.equal(r.status,0,r.stderr);assert.equal(r.stdout.trim(),wanted);assert.equal(r.stderr,'');assert.doesNotMatch(r.stdout,/secret@example/);}
});
for(const input of ['{} {}','[]','{"name":'])test('Eventarc malformed JSON '+input,{skip:!available},()=>{const r=spawnSync(jq,['-sr',filter],{input,encoding:'utf8'});assert.notEqual(r.status,0);assert.equal(r.stdout,'');});
test('Eventarc probe has exactly one bounded read-only query and no writes',()=>{assert.equal((source.match(/gcloud eventarc triggers describe/g)||[]).length,1);assert.match(source,/60s gcloud/);assert.match(source,/head -c 65537/);assert.match(source,/head -c 257/);assert.doesNotMatch(source,/\b(?:rm|mkdir|chmod|curl|wget|firebase)\b/);});
