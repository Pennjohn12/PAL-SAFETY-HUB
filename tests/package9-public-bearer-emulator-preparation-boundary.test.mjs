import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createRequire} from 'node:module';

const require=createRequire(import.meta.url);
const {COMPLETE,PHASES,TITLES,classify}=require('../tools/package9-public-bearer-phase-classifier');
const read=name=>fs.readFileSync(new URL(`../${name}`,import.meta.url));
const text=name=>read(name).toString('utf8');
const digest=value=>crypto.createHash('sha256').update(value).digest('hex');

test('public-bearer emulator preparation pins final local sources and literal Firestore boundary',()=>{
  const expected={
    'firestore.rules':'1894f9a97b43f2c1d01e65dc8f1e884adb394d8e0d567264068978b4fd5ac6c7',
    'functions/public-capability-policy.js':'9d689830f9cb76a13a7f8078e0df431af8d8cfe88e34a6f5338ae0767e6529e0',
    'assets/js/security/public-links.js':'96a4b3e435ccd786982aaf53c0035aa4febd6265f032c303ed110ed2cf5f8034'
  };
  for(const [name,hash] of Object.entries(expected))assert.equal(digest(read(name)),hash,name);
  const config=JSON.parse(text('firebase.package9.public-bearer-emulator.json'));
  assert.equal(config.firestore.rules,'firestore.rules');
  assert.deepEqual(config.emulators.firestore,{host:'127.0.0.1',port:8101});
  assert.deepEqual(config.emulators.hub,{host:'127.0.0.1',port:4421});
  assert.equal(config.emulators.ui.enabled,false);
  assert.equal(config.emulators.singleProjectMode,true);
});

test('matrix covers active state exact bearer mutations lifecycle and real daily transaction gate',()=>{
  const matrix=text('tests/security-emulator/package9-public-bearer.emulator.test.mjs');
  for(const value of ['demo-pal-package9-public-bearer','127.0.0.1:8101','withSecurityRulesDisabled',
    'assertSucceeds(updateDoc','assertFails(updateDoc','ticketExpired','ticketRevoked','safetyExpired','safetyRevoked',
    "'x'.repeat(200001)","'x'.repeat(121)",'evaluateDailyAccessTransaction','Promise.allSettled',
    "['create','full']",'replay','conflict',COMPLETE])assert.ok(matrix.includes(value),value);
  assert.match(matrix,/manifest\.length,18/);
  assert.match(matrix,/submissionPath\('A'\),submissionPath\('B'\)/);
  assert.match(matrix,/environment\.withSecurityRulesDisabled\(async context=>\{[\s\S]*daily gate atomically/);
  assert.doesNotMatch(matrix,/let environment,adminDb|adminDb=context\.firestore/);
  assert.doesNotMatch(matrix,/https:\/\/|onCall|onRequest|firebase-functions/);
  const backend=text('functions/index.js');
  assert.match(backend,/evaluateDailyAccessTransaction\(\{[\s\S]*transaction, sessionRef, submissionRef, submission/);
});

test('strict classifier accepts only exact seven-row completion and fixed single-row failures',()=>{
  const summary=(pass,fail,skipped=0)=>`# tests 7\n# pass ${pass}\n# fail ${fail}\n# skipped ${skipped}\n`;
  const rows=failed=>TITLES.map((title,index)=>`${index===failed?'not ok':'ok'} ${index+1} - ${title}`).join('\n')+'\n';
  const passed=`${rows(-1)}# ${COMPLETE}\n${summary(7,0)}`;
  assert.deepEqual(classify(passed,0),{phase:'PASS',complete:true,valid:true});
  TITLES.forEach((title,index)=>assert.deepEqual(classify(
    `${rows(index)}# ${COMPLETE}\n${summary(6,1)}`,1),
    {phase:PHASES[index],complete:false,valid:true}));
  assert.equal(classify(passed,1).phase,'MALFORMED_EVIDENCE');
  assert.equal(classify(`${rows(-1)}# ${COMPLETE}\n# ${COMPLETE}\n${summary(7,0)}`,0).phase,'MALFORMED_EVIDENCE');
  assert.equal(classify(`not ok 1 - lookalike\n${rows(-1)}# ${COMPLETE}\n${summary(6,1)}`,1).valid,false);
  assert.equal(classify(`# ${COMPLETE}\n${summary(7,0)}`,0).phase,'MALFORMED_EVIDENCE');
  assert.equal(classify(`${rows(-1)}${summary(7,0)}`,0).phase,'MATRIX_INCOMPLETE');
  assert.equal(classify(`${rows(-1)}${rows(-1)}# ${COMPLETE}\n${summary(7,0)}`,0).valid,false);
  assert.equal(classify(summary(7,0),0).phase,'MALFORMED_EVIDENCE');
});

test('actual Node TAP framing feeds the strict classifier end to end',()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'pal-p9-classifier-'));
  try{
    const fixture=path.join(root,'fixture.mjs'),stdout=path.join(root,'stdout'),stderr=path.join(root,'stderr');
    const body=`import test,{after} from 'node:test';\n${JSON.stringify(TITLES)}.forEach(title=>test(title,()=>{}));\nafter(()=>process.stdout.write('${COMPLETE}\\n'));\n`;
    fs.writeFileSync(fixture,body,{encoding:'utf8',flag:'wx'});
    const childEnv={...process.env};delete childEnv.NODE_TEST_CONTEXT;
    const child=spawnSync(process.execPath,['--test','--test-reporter=tap',fixture],{encoding:'utf8',env:childEnv});
    assert.equal(child.status,0);
    assert.deepEqual(classify(`${child.stdout}\n${child.stderr}`,child.status),{phase:'PASS',complete:true,valid:true});
    fs.writeFileSync(stdout,child.stdout,{flag:'wx'});fs.writeFileSync(stderr,child.stderr,{flag:'wx'});
    const classified=spawnSync(process.execPath,[fileURLToPath(new URL('../tools/package9-public-bearer-phase-classifier.js',import.meta.url)),
      String(child.status),stdout,stderr],{encoding:'utf8'});
    assert.equal(classified.status,0);assert.equal(classified.stderr,'');
    assert.equal(classified.stdout,'PHASE=PASS;COMPLETE=1;VALID=1\n');
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('runner is pinned to the isolated Firestore-only seven-test boundary',()=>{
  const runner=text('tools/package9-public-bearer-emulator-run.ps1');
  for(const value of [
    "$project = 'demo-pal-package9-public-bearer'",
    "firebase.package9.public-bearer-emulator.json",
    "tests\\security-emulator\\package9-public-bearer.emulator.test.mjs",
    "tools\\package9-public-bearer-phase-classifier.js",
    "pal-package9-public-bearer-final",
    '$ports = @(8101, 4421, 9150, 8285)',
    "@('emulators:exec','--project',$project,'--config',$config,'--only','firestore',$command)",
    "'# tests 7'","'# pass 7'","'# fail 0'","'# skipped 0'",
    'PACKAGE9_PUBLIC_BEARER_DEMO_PASS','PACKAGE9_PUBLIC_BEARER_CLEANUP_PASS','PACKAGE9_PUBLIC_BEARER_CLEANUP_PRESERVED',
    'Initialize-SecureWorkspace','Invoke-OwnedWorkspaceCleanup','Invoke-Bounded','Stop-ExactTree','Remove-ExactArtifacts',
    "'firebase.package9.public-bearer-emulator.json'='a8d09a7c04da46d6c7e36113c9b659f8e2da64d037b8864811720803d5ec6e7e'",
    "'tests/security-emulator/package9-public-bearer.emulator.test.mjs'='4832c9a2ec264d944d9da22bdd8dc2f6de91c926fd646754988f7cde2b2cda2c'",
    "'firestore.rules'='1894f9a97b43f2c1d01e65dc8f1e884adb394d8e0d567264068978b4fd5ac6c7'",
    "'functions/public-capability-policy.js'='9d689830f9cb76a13a7f8078e0df431af8d8cfe88e34a6f5338ae0767e6529e0'",
    "'assets/js/security/public-links.js'='96a4b3e435ccd786982aaf53c0035aa4febd6265f032c303ed110ed2cf5f8034'",
    "'tools/package9-public-bearer-phase-classifier.js'='eadc8b374c55e82c0bad253b2760b568de008064184b9134f790cf1b96f862ea'"
  ])assert.ok(runner.includes(value),value);
  assert.doesNotMatch(runner,/--only['\",\s]+(?:functions|storage|auth)|firebase\s+(?:deploy|login|use)|--project\s+pal-safety-hub-(?:staging|production)/i);
  assert.equal((runner.match(/Invoke-Bounded \$cli \$arguments/g)||[]).length,1);
});
