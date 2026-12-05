import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync,mkdtempSync,rmSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import path from 'node:path';
const source=readFileSync(new URL('../tools/package8-staging-readonly-inventory-v7.sh',import.meta.url),'utf8');
const jq=process.env.PAL_P8_JQ||'jq',available=spawnSync(jq,['--version']).status===0;
const filter=source.match(/^readonly P6_CVD_SCHEDULER_FILTER='(.*)'$/m)[1];
const fixtures=source.match(/<<'P8_SCHEDULER_FIXTURES'\n([\s\S]*?)P8_SCHEDULER_FIXTURES\n/)[1].trim().split('\n');
for(const [i,line] of fixtures.entries()) test(`real jq v7 full CVD binding fixture ${i+1}`,{skip:!available},()=>{
  const divider=line.indexOf('|'),expected=line.slice(0,divider),input=line.slice(divider+1);
  const r=spawnSync(jq,['-sr',filter],{input,encoding:'utf8'});
  if(expected==='PROCESS'){assert.notEqual(r.status,0);assert.equal(r.stdout,'');}
  else{assert.equal(r.status,0,r.stderr);assert.equal(r.stdout.trim(),expected==='PASS'?'ENABLED':'DRIFT');assert.equal(r.stderr,'');}
});
test('v7 exact embedded scheduler gate passes through real jq before any cloud path',{skip:!available},()=>{
  const root=mkdtempSync(path.join(tmpdir(),'p8-v7-jq-'));
  try{
    const posix=p=>p.replaceAll('\\','/').replace(/^([A-Za-z]):/,(_,d)=>`/${d.toLowerCase()}`);
    // Windows jq needs -b to preserve the Linux LF output contract.
    const helper=`jq(){ '${posix(jq)}' -b "$@"; }\n`;
    const file=path.join(root,'selftest.sh');writeFileSync(file,source.replace('created_root=0',helper+'created_root=0').replace('if [[ "$INVENTORY_MODE" == scheduler-self-test-only ]]; then',helper+'if [[ "$INVENTORY_MODE" == scheduler-self-test-only ]]; then'));
    const r=spawnSync('C:/Program Files/Git/bin/bash.exe',[posix(file)],{env:{...process.env,PAL_P8_INVENTORY_MODE:'scheduler-self-test-only',PAL_P8_DIAGNOSTIC_MODE:''},encoding:'utf8'});
    assert.equal(r.status,0,r.stderr);assert.equal(r.stdout,'P6_CVD_SCHEDULER_SELF_TEST_PASS\n');assert.equal(r.stderr,'');
  }finally{rmSync(root,{recursive:true,force:true});}
});
