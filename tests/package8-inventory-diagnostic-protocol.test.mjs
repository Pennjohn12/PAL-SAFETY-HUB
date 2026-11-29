import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';

const root=path.resolve(import.meta.dirname,'..');
const script=path.join(root,'tools/package8-inventory-diagnostic-protocol.sh');
const source=fs.readFileSync(script,'utf8');
const bash='C:/Program Files/Git/bin/bash.exe';

test('protocol is bounded, fixed-output, local, and read-only',()=>{
  assert.match(source,/readonly P8_DIAGNOSTIC_LIMIT=8192/);
  assert.match(source,/P8_DIAG\\ \(P7_SELF_TEST_PASS/);
  for(const marker of ['DIAGNOSTIC_COMPLETE_SUCCESS','DIAGNOSTIC_CLEANUP_FAILED','DIAGNOSTIC_PARTIAL_AFTER_PROPOSED_SA','DIAGNOSTIC_INVALID','DIAGNOSTIC_CAPPED']) assert.ok(source.includes(marker),marker);
  assert.doesNotMatch(source,/\bgcloud\b|\bfirebase\b|\bcurl\b|\bwget\b|access-token|\brm\b|\bmv\b|\bcp\b|chmod|chown/i);
  assert.doesNotMatch(source,/cat .*input|printf.*event|echo.*event/);
});

test('every complete and partial sequence maps to one fixed line',()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'p8-diag-protocol-'));
  try {
    const file=path.join(dir,'events');
    const filePosix=spawnSync(bash,['-lc',`cygpath -u '${file.replaceAll('\\','/')}'`],{encoding:'utf8'}).stdout.trim();
    const scriptPosix=spawnSync(bash,['-lc',`cygpath -u '${script.replaceAll('\\','/')}'`],{encoding:'utf8'}).stdout.trim();
    const run=lines=>{fs.writeFileSync(file,lines);const before=fs.readFileSync(file);const r=spawnSync(bash,[scriptPosix,filePosix],{encoding:'utf8'});assert.equal(r.status,0);assert.equal(r.stderr,'');assert.deepEqual(fs.readFileSync(file),before);assert.equal(r.stdout.trim().split(/\r?\n/u).length,1);return r.stdout.trim();};
    assert.equal(run(''),'DIAGNOSTIC_EMPTY');
    assert.equal(run('P8_DIAG CLEANUP_PASS\n'),'DIAGNOSTIC_PARTIAL_BEFORE_P7');
    assert.equal(run('P8_DIAG P7_SELF_TEST_PASS\nP8_DIAG CLEANUP_PASS\n'),'DIAGNOSTIC_PARTIAL_AFTER_P7');
    assert.equal(run('P8_DIAG P7_SELF_TEST_PASS\nP8_DIAG SESSION_PASS\nP8_DIAG CLEANUP_PASS\n'),'DIAGNOSTIC_PARTIAL_AFTER_SESSION');
    assert.equal(run('P8_DIAG P7_SELF_TEST_PASS\nP8_DIAG SESSION_PASS\nP8_DIAG PROPOSED_SA_ABSENT\nP8_DIAG CLEANUP_PASS\n'),'DIAGNOSTIC_PARTIAL_AFTER_PROPOSED_SA');
    assert.equal(run('P8_DIAG P7_SELF_TEST_PASS\nP8_DIAG SESSION_PASS\nP8_DIAG PROPOSED_SA_PRESENT\nP8_DIAG SOURCE_SUCCESS\nP8_DIAG CLEANUP_PASS\n'),'DIAGNOSTIC_COMPLETE_SUCCESS');
    const legal=[
      ['FAIL_STARTUP','', 'DIAGNOSTIC_COMPLETE_FAIL_STARTUP'],
      ['FAIL_P7_SELF_TEST','', 'DIAGNOSTIC_COMPLETE_FAIL_P7_SELF_TEST'],
      ['FAIL_SESSION','P8_DIAG P7_SELF_TEST_PASS\n','DIAGNOSTIC_COMPLETE_FAIL_SESSION'],
      ['FAIL_PROPOSED_SA','P8_DIAG P7_SELF_TEST_PASS\nP8_DIAG SESSION_PASS\n','DIAGNOSTIC_COMPLETE_FAIL_PROPOSED_SA'],
      ['FAIL_INFRASTRUCTURE','P8_DIAG P7_SELF_TEST_PASS\nP8_DIAG SESSION_PASS\nP8_DIAG PROPOSED_SA_ABSENT\n','DIAGNOSTIC_COMPLETE_FAIL_INFRASTRUCTURE'],
      ['FAIL_PROCESSING','P8_DIAG P7_SELF_TEST_PASS\nP8_DIAG SESSION_PASS\nP8_DIAG PROPOSED_SA_PRESENT\n','DIAGNOSTIC_COMPLETE_FAIL_PROCESSING'],
      ['FAIL_FINAL_OUTPUT','P8_DIAG P7_SELF_TEST_PASS\nP8_DIAG SESSION_PASS\nP8_DIAG PROPOSED_SA_ABSENT\n','DIAGNOSTIC_COMPLETE_FAIL_FINAL_OUTPUT']
    ];
    for(const [failure,prefix,expected] of legal) assert.equal(run(`${prefix}P8_DIAG ${failure}\nP8_DIAG CLEANUP_PASS\n`),expected);
    assert.equal(run('P8_DIAG P7_SELF_TEST_PASS\nP8_DIAG CLEANUP_FAIL\n'),'DIAGNOSTIC_CLEANUP_FAILED');
  } finally {fs.rmSync(dir,{recursive:true,force:true});}
});

test('malformed duplicate reordered extra and sensitive events fail closed',()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'p8-diag-invalid-'));
  try {
    const file=path.join(dir,'events');
    const filePosix=spawnSync(bash,['-lc',`cygpath -u '${file.replaceAll('\\','/')}'`],{encoding:'utf8'}).stdout.trim();
    const scriptPosix=spawnSync(bash,['-lc',`cygpath -u '${script.replaceAll('\\','/')}'`],{encoding:'utf8'}).stdout.trim();
    const run=lines=>{fs.writeFileSync(file,lines);return spawnSync(bash,[scriptPosix,filePosix],{encoding:'utf8'}).stdout.trim();};
    for(const value of [
      'secret@example.invalid\nP8_DIAG CLEANUP_PASS\n',
      'P8_DIAG SESSION_PASS\nP8_DIAG CLEANUP_PASS\n',
      'P8_DIAG P7_SELF_TEST_PASS\nP8_DIAG P7_SELF_TEST_PASS\nP8_DIAG CLEANUP_PASS\n',
      'P8_DIAG P7_SELF_TEST_PASS\nP8_DIAG CLEANUP_PASS\nP8_DIAG SESSION_PASS\n',
      ' P8_DIAG CLEANUP_PASS\n',
      'P8_DIAG FAIL_bad\nP8_DIAG CLEANUP_PASS\n',
      'P8_DIAG FAIL_SECRET_EMAIL_UID_TOKEN\nP8_DIAG CLEANUP_PASS\n',
      `P8_DIAG FAIL_${'A'.repeat(4000)}\nP8_DIAG CLEANUP_PASS\n`,
      'P8_DIAG SOURCE_SUCCESS\nP8_DIAG CLEANUP_PASS\n',
      'P8_DIAG P7_SELF_TEST_PASS\nP8_DIAG SESSION_PASS\nP8_DIAG PROPOSED_SA_ABSENT\nP8_DIAG SOURCE_SUCCESS\nP8_DIAG CLEANUP_PASS\nP8_DIAG CLEANUP_PASS\n'
    ]) assert.equal(run(value),'DIAGNOSTIC_INVALID');
    const failures=['FAIL_STARTUP','FAIL_P7_SELF_TEST','FAIL_SESSION','FAIL_PROPOSED_SA','FAIL_INFRASTRUCTURE','FAIL_PROCESSING','FAIL_FINAL_OUTPUT'];
    const prefixes=['','P8_DIAG P7_SELF_TEST_PASS\n','P8_DIAG P7_SELF_TEST_PASS\nP8_DIAG SESSION_PASS\n','P8_DIAG P7_SELF_TEST_PASS\nP8_DIAG SESSION_PASS\nP8_DIAG PROPOSED_SA_ABSENT\n'];
    const legalState={FAIL_STARTUP:0,FAIL_P7_SELF_TEST:0,FAIL_SESSION:1,FAIL_PROPOSED_SA:2,FAIL_INFRASTRUCTURE:3,FAIL_PROCESSING:3,FAIL_FINAL_OUTPUT:3};
    for(const failure of failures) for(let state=0;state<prefixes.length;state++) if(state!==legalState[failure]) assert.equal(run(`${prefixes[state]}P8_DIAG ${failure}\nP8_DIAG CLEANUP_PASS\n`),'DIAGNOSTIC_INVALID');
    assert.equal(run('x'.repeat(8192)),'DIAGNOSTIC_CAPPED');
  } finally {fs.rmSync(dir,{recursive:true,force:true});}
});
