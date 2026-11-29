import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync,execFileSync} from 'node:child_process';
import {readFileSync,writeFileSync,mkdtempSync,rmSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';

const repo=path.resolve(import.meta.dirname,'..');
const bash='C:/Program Files/Git/bin/bash.exe';
const posix=p=>p.replaceAll('\\','/').replace(/^([A-Za-z]):/,(_,d)=>`/${d.toLowerCase()}`);
const source=readFileSync(path.join(repo,'tools/package8-staging-readonly-inventory-v7.sh'),'utf8');
const helper=source.slice(source.indexOf('readonly P6_CVD_SCHEDULER_FILTER='),source.indexOf('p6_scheduler_self_test()'));
const sha=b=>createHash('sha256').update(b).digest('hex');

// Processor doubles test the exact Bash contract, not jq compatibility.
const cases=[
  ['ENABLED','ENABLED\n',0,'PASS',0],
  ['valid drift','DRIFT\n',0,'DRIFT',1],
  ['missing state','',5,'PROCESS',1],
  ['wrong type','',5,'PROCESS',1],
  ['malformed JSON','',4,'PROCESS',1],
  ['jq failure','ENABLED\n',7,'PROCESS',1],
  ['sensitive text','secret@example.invalid /private/token\n',0,'PROCESS',1],
  ['extra LF','ENABLED\n\n',0,'PROCESS',1],
  ['missing LF','ENABLED',0,'PROCESS',1],
  ['extra result','ENABLED\nDRIFT\n',0,'PROCESS',1],
  ['CRLF','ENABLED\r\n',0,'PROCESS',1],
  ['capped output','x'.repeat(100000),0,'PROCESS',1],
  ['empty output','',0,'PROCESS',1],
  ['NUL injection','ENABLED\0\n',0,'PROCESS',1],
];
for(const [label,output,exit,expected,status] of cases) test(`v7 scheduler ${label} has one fixed marker and empty stderr`,()=>{
  const root=mkdtempSync(path.join(tmpdir(),'p8-v7-scheduler-'));
  try{
    writeFileSync(path.join(root,'processor-output'),output);
    const script=path.join(root,'fixture.sh');
    writeFileSync(script,`#!/usr/bin/env bash\nset -Eeuo pipefail\nexec 2>/dev/null\njq(){ printf '%s\\n' 'secret@example.invalid' >&2; cat '${posix(path.join(root,'processor-output'))}'; return ${exit}; }\n${helper}\np6_scheduler_classify\n`);
    const r=spawnSync(bash,[posix(script)],{encoding:'utf8',timeout:10000});
    assert.equal(r.status,status);assert.equal(r.stdout,`P6_CVD_SCHEDULER_${expected}\n`);assert.equal(r.stderr,'');
  }finally{rmSync(root,{recursive:true,force:true});}
  assert.equal(existsSync(root),false);
});

const stages=['P8_COUNTS','P7_BINDING','P6_SCANNER_REVISION','P6_SCANNER_TRAFFIC','P6_CVD_SCHEDULER','P6_EVENTARC','API_CHECKS','IAM_COUNTS','MANIFEST'];
function classify(lines){
  const root=mkdtempSync(path.join(tmpdir(),'p8-v7-protocol-'));
  try{const file=path.join(root,'events');writeFileSync(file,lines.join('\n')+'\n');return spawnSync(bash,['tools/package8-inventory-diagnostic-protocol-v7.sh',posix(file)],{cwd:repo,encoding:'utf8'});}
  finally{rmSync(root,{recursive:true,force:true});}
}
const prefix=['P7_SELF_TEST_PASS','SESSION_PASS','PROPOSED_SA_ABSENT'];
for(const reason of ['PROCESS','DRIFT']) test(`v7 ${reason} diagnostic is accepted only at scheduler and rejects injection`,()=>{
  for(let n=0;n<=stages.length;n++){
    const lines=[...prefix,...stages.slice(0,n).map(s=>`STAGE_${s}`),`FAIL_P6_CVD_SCHEDULER_${reason}`,'CLEANUP_PASS'].map(s=>`P8_DIAG_V7 ${s}`);
    const r=classify(lines);assert.equal(r.status,0);assert.equal(r.stderr,'');
    assert.equal(r.stdout,n===5?`DIAGNOSTIC_V7_COMPLETE_FAIL_P6_CVD_SCHEDULER_${reason}\n`:'DIAGNOSTIC_V7_INVALID\n');
    if(n===5){for(const extra of [lines[lines.length-2],'secret@example.invalid']) assert.equal(classify([...lines,extra]).stdout,'DIAGNOSTIC_V7_INVALID\n');}
  }
});

test('v7 source dispatch and chain pin exact fresh bytes; v5 remains unchanged',()=>{
  assert.match(source,/scheduler_result=\$\(p6_scheduler_classify </);
  assert.match(source,/P6_CVD_SCHEDULER_DRIFT:1\) fail P6_CVD_SCHEDULER_DRIFT/);
  assert.match(source,/\*\) fail P6_CVD_SCHEDULER_PROCESS/);
  assert.ok(source.indexOf('scheduler_gate=$(p6_scheduler_self_test)')<source.indexOf('gcloud auth list'));
  assert.ok(source.indexOf('if [[ "$INVENTORY_MODE" == scheduler-self-test-only ]]')<source.indexOf('created_root=0'));
  assert.match(helper,/length != 1/);assert.match(helper,/type != "object"/);assert.match(helper,/all\(\.\[\]; type == "string" and length > 0\)/);
  for(const kind of ['wrapper','readback','diagnostic-readback']){
    const t=readFileSync(path.join(repo,`tools/package8-inventory-durable-v7-${kind}.sh`),'utf8');
    assert.match(t,/evidence-v7-d4c2376/);assert.doesNotMatch(t,/v5|V5/);
    if(kind==='wrapper') assert.ok(t.includes(sha(Buffer.from(source))));
    if(kind!=='readback') for(const reason of ['PROCESS','DRIFT']) assert.ok(t.includes(`DIAGNOSTIC_V7_COMPLETE_FAIL_P6_CVD_SCHEDULER_${reason}`));
  }
  assert.equal(sha(readFileSync(path.join(repo,'tools/package8-staging-readonly-inventory-v5.sh'))),'9969103e2c9dda18a854cffb210f36e064db918dc0f8753c843cb13511ae61cd');
  for(const file of ['package8-staging-readonly-inventory-v7.sh','package8-inventory-diagnostic-protocol-v7.sh',...['wrapper','readback','diagnostic-readback'].map(k=>`package8-inventory-durable-v7-${k}.sh`)]) execFileSync(bash,['-n',`tools/${file}`],{cwd:repo});
});

for(const [label,output,exit,expected] of cases.slice(0,7)) test(`v7 inventory ${label} routes the exact classifier and cleans its private root`,()=>{
  const root=mkdtempSync(path.join(tmpdir(),'p8-v7-source-')),work=path.join(root,'work');
  try{
    writeFileSync(path.join(root,'processor-output'),output);
    let script=source.slice(0,source.indexOf('scheduler_gate_rc=0'));
    script=script.replace(/readonly INVENTORY_ROOT='[^']+'/ ,()=>`readonly INVENTORY_ROOT='${posix(work)}'`);
    const block=source.slice(source.indexOf('processing_stage=P6_CVD_SCHEDULER\n'),source.indexOf('processing_stage=P6_EVENTARC\n'));
    script+=`\nmkdir -m 700 "$INVENTORY_ROOT"\ncreated_root=1\n: >"$INVENTORY_ROOT/scheduler-pal-staging-cvd-update.json"\njq(){ cat '${posix(path.join(root,'processor-output'))}'; return ${exit}; }\n${block}\nprintf '%s\\n' P6_CVD_SCHEDULER_PASS\n`;
    const file=path.join(root,'source.sh');writeFileSync(file,script);
    const r=spawnSync(bash,[posix(file)],{encoding:'utf8',env:{...process.env,PAL_P8_INVENTORY_MODE:'inventory',PAL_P8_DIAGNOSTIC_MODE:''},timeout:10000});
    assert.equal(r.status,expected==='PASS'?0:1);assert.equal(r.stderr,'');
    assert.equal(r.stdout,(expected==='PASS'?'P6_CVD_SCHEDULER_PASS':`INVENTORY_FAIL_P6_CVD_SCHEDULER_${expected}`)+'\nINVENTORY_CLEANUP_PASS\n');
    assert.equal(existsSync(work),false);
  }finally{rmSync(root,{recursive:true,force:true});}
});
