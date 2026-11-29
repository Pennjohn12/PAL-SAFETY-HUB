import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync,mkdtempSync,rmSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
const source=readFileSync(new URL('../tools/package8-staging-readonly-inventory-v8.sh',import.meta.url),'utf8');
const jq=process.env.PAL_P8_JQ||'jq',available=spawnSync(jq,['--version']).status===0;
const bash='C:/Program Files/Git/bin/bash.exe';
const posix=p=>p.replaceAll('\\','/').replace(/^([A-Za-z]):/,(_,d)=>`/${d.toLowerCase()}`);
const helper=source.slice(source.indexOf('readonly P6_EVENTARC_FILTER='),source.indexOf('created_root=0'));
const fixtures=source.match(/<<'P8_EVENTARC_FIXTURES'\n([\s\S]*?)P8_EVENTARC_FIXTURES\n/)[1].trim().split('\n');
const filter=source.match(/^readonly P6_EVENTARC_FILTER='(.*)'$/m)[1];
for(const [name,change] of [['operator type',v=>{v.eventFilters[0].operator=42;}],['path type',v=>{v.destination.cloudRun.path=null;}],['attribute type',v=>{v.eventFilters[0].attribute=null;}]])test('v8 malformed optional '+name,{skip:!available},()=>{const v=JSON.parse(fixtures[0].slice(5));change(v);const r=spawnSync(jq,['-sr',filter],{input:JSON.stringify(v),encoding:'utf8'});assert.notEqual(r.status,0);assert.equal(r.stdout,'');});
for(const [i,line] of fixtures.entries())test('v8 real jq Eventarc fixture '+i,{skip:!available},()=>{
 const split=line.indexOf('|'),expected=line.slice(0,split),input=line.slice(split+1);
 const r=spawnSync(jq,['-sr',filter],{input,encoding:'utf8'});
 if(expected==='PROCESS'){assert.notEqual(r.status,0);assert.equal(r.stdout,'');}else{assert.equal(r.status,0,r.stderr);assert.equal(r.stdout.trim(),expected);assert.equal(r.stderr,'');}
});
function run(script){const root=mkdtempSync(path.join(tmpdir(),'p8-v8-eventarc-'));try{const p=path.join(root,'test.sh');writeFileSync(p,`set -Eeuo pipefail\nexec 2>/dev/null\n${script}`);return spawnSync(bash,[posix(p)],{encoding:'utf8',timeout:15000});}finally{rmSync(root,{recursive:true,force:true});}}
test('v8 embedded Eventarc self-test gate passes exact real jq pipeline',{skip:!available},()=>{const r=run(`jq(){ '${posix(jq)}' -b "$@"; }\n${helper}\np6_eventarc_self_test`);assert.equal(r.status,0);assert.equal(r.stderr,'');assert.equal(r.stdout,'P6_EVENTARC_SELF_TEST_PASS\n');});
for(const [label,output,rc,expected] of [['pass','PASS\\n',0,'PASS'],['drift','DRIFT\\n',0,'DRIFT'],['jq failure','PASS\\n',7,'PROCESS'],['missing LF','PASS',0,'PROCESS'],['extra LF','PASS\\n\\n',0,'PROCESS'],['NUL','PASS\\0\\n',0,'PROCESS'],['CRLF','PASS\\r\\n',0,'PROCESS'],['sensitive','secret@example.invalid\\n',0,'PROCESS'],['empty','',0,'PROCESS']])test('v8 fixed Eventarc classifier '+label,()=>{const r=run(`jq(){ printf '${output}'; return ${rc}; }\n${helper}\np6_eventarc_classify`);assert.equal(r.status,expected==='PASS'?0:1);assert.equal(r.stdout,`P6_EVENTARC_${expected}\n`);assert.equal(r.stderr,'');});
test('v8 fresh scripts pin exact bytes and Eventarc processing/drift markers',()=>{
 const sha=s=>createHash('sha256').update(s).digest('hex');
 assert.ok(source.indexOf('eventarc_gate=$(p6_eventarc_self_test)')<source.indexOf('gcloud auth list'));
 assert.doesNotMatch(source,/\.eventFilters\.(bucket|type)/);
 assert.ok(source.indexOf('canonicalize P6_EVENTARC ')>source.indexOf('eventarc_result=$(p6_eventarc_classify'));
 assert.match(source,/P6_EVENTARC_DRIFT:1\) fail P6_EVENTARC_DRIFT/);
 for(const kind of ['wrapper','readback','diagnostic-readback']){const s=readFileSync(new URL(`../tools/package8-inventory-durable-v8-${kind}.sh`,import.meta.url),'utf8');assert.match(s,/evidence-v8-156decf/);if(kind==='wrapper')assert.ok(s.includes(sha(source)));if(kind!=='readback')for(const reason of ['PROCESS','DRIFT'])assert.ok(s.includes(`DIAGNOSTIC_V8_COMPLETE_FAIL_P6_EVENTARC_${reason}`));assert.equal(spawnSync(bash,['-n',`tools/package8-inventory-durable-v8-${kind}.sh`]).status,0);}
 assert.equal(sha(readFileSync(new URL('../tools/package8-staging-readonly-inventory-v7.sh',import.meta.url))),'45295e222929fad1c2bb2e5c8c65c60019e86624a6a8f3ff5252098c34b45c8e');
});
test('v8 protocol permits fixed Eventarc reasons only at its exact stage',()=>{
 const stages=['P8_COUNTS','P7_BINDING','P6_SCANNER_REVISION','P6_SCANNER_TRAFFIC','P6_CVD_SCHEDULER','P6_EVENTARC','API_CHECKS','IAM_COUNTS','MANIFEST'];
 for(const reason of ['PROCESS','DRIFT'])for(let n=0;n<=stages.length;n++){
  const lines=['P7_SELF_TEST_PASS','SESSION_PASS','PROPOSED_SA_ABSENT',...stages.slice(0,n).map(s=>'STAGE_'+s),'FAIL_P6_EVENTARC_'+reason,'CLEANUP_PASS'].map(s=>'P8_DIAG_V8 '+s).join('\n')+'\n';
  const root=mkdtempSync(path.join(tmpdir(),'p8-v8-protocol-'));try{const p=path.join(root,'events');writeFileSync(p,lines);const r=spawnSync(bash,['tools/package8-inventory-diagnostic-protocol-v8.sh',posix(p)],{encoding:'utf8'});assert.equal(r.status,0);assert.equal(r.stderr,'');assert.equal(r.stdout,n===6?`DIAGNOSTIC_V8_COMPLETE_FAIL_P6_EVENTARC_${reason}\n`:'DIAGNOSTIC_V8_INVALID\n');}finally{rmSync(root,{recursive:true,force:true});}
 }
});
