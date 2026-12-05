import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
import {createStartGate,createStartedTracker} from './security-emulator/package9-sms-callback-contention-guard.mjs';
import {settleStarted} from './security-emulator/package9-new-staff-mfa-preparation-guards.mjs';

const require=createRequire(import.meta.url);
const {COMPLETE,PHASES,TITLES,classify}=require('../tools/package9-sms-callback-phase-classifier');
const root=new URL('../',import.meta.url),read=name=>fs.readFileSync(new URL(name,root));
const text=name=>read(name).toString('utf8'),digest=value=>crypto.createHash('sha256').update(value).digest('hex');

test('SMS callback emulator candidate pins one exact Firestore-only source set',()=>{
  const expected={
    'functions/sms-delivery-callback-policy.js':'e477d02e476b35ec8f2cf077996e19a5117f4afe3512250c1c881070de5f6b50',
    'functions/sms-delivery-callback-handler.js':'400300f3b08fea2f7033d4da7fd6f33d9a3b081f4718416dda5b186107ea063e',
    'functions/sms-delivery-callback-transaction-adapter.js':'b4a0071e34e49e77dfe8bf11a0ce3aff80df83ea658e38ac070d4426f98eff8a',
    'firestore.package9.sms-callback-demo.rules':'7bff2de50c73415a3b12a6783f42ff621b1b04803ffc4e2634e6ba68e5d655f9',
    'firebase.package9.sms-callback-emulator.json':'e485851e00f9f5db63521fa68fd7e924310f1550aed52061fdd99712e86330c3',
    'tests/security-emulator/package9-sms-callback.emulator.test.mjs':'d4bd83e6e2494aff0126c70336b46eeb2888ed4c8dfc63872a2cc47069ddcea3',
    'tests/security-emulator/package9-sms-callback-contention-guard.mjs':'0b8491b69f1273e1764536171c6ab4f7bb5203a28373d7c3aad4f3bd888043c5',
    'tests/security-emulator/package9-new-staff-mfa-preparation-guards.mjs':'ddf742a300929299027166f2be7a0bfaeb84021ed40321ddfd99c07a8a01bb4d',
    'tools/package9-sms-callback-phase-classifier.js':'7c19e6d109441738e8c3bb237a12da789105bbba30519dafcc739185393d4d62',
    'tools/package9-factor-emulator-deps/package.json':'f9884f296d7f7d702155fb9026eb5c7925f29b42e1c9216a35703d885bb092fc',
    'tools/package9-factor-emulator-deps/pnpm-lock.yaml':'483547d6b37b5c6735fb71ca2a2762ebd4208de88a914d498db13eefd7cd4bf8',
    'tools/package9-factor-firestore-preflight.cjs':'840f87215d42dda43617a68d3264b659633c1e6c53c3bf69b159f61f1f1ce61b'
  };
  for(const [name,hash] of Object.entries(expected))assert.equal(digest(read(name)),hash,name);
  const config=JSON.parse(text('firebase.package9.sms-callback-emulator.json'));
  assert.equal(config.firestore.rules,'firestore.package9.sms-callback-demo.rules');
  assert.deepEqual(config.emulators.firestore,{host:'127.0.0.1',port:8102});
  assert.deepEqual(config.emulators.hub,{host:'127.0.0.1',port:4422});
  assert.equal(config.emulators.ui.enabled,false);assert.equal(config.emulators.singleProjectMode,true);
});

test('matrix uses actual candidate modules Admin Firestore and exact owned cleanup',()=>{
  const matrix=text('tests/security-emulator/package9-sms-callback.emulator.test.mjs');
  for(const value of ['createSmsDeliveryCallbackHandler','createSmsDeliveryCallbackTransactionAdapter',
    "collection('integrationSmsLogs')",'runTransaction','transaction.delete','fixtureOwner','crypto.randomUUID()',
    'createStartGate','settleStarted(started,20000)','tracker.drain(20000)','decisionRuns>=2',
    'RETRY_OBSERVED','SERVER_SERIALIZED','callbackTokenHash','providerAccountSid','providerId',
    'Callback unavailable','text-delivery',COMPLETE])assert.ok(matrix.includes(value),value);
  assert.match(matrix,/for\(const id of Object\.values\(ids\)\)assert\.equal\(\(await ref\(id\)\.get\(\)\)\.exists,false,id\)/);
  assert.doesNotMatch(matrix,/\bfetch\s*\(|https\.request|twilio\.com\/2010|sendAppText|TWILIO_AUTH_TOKEN/);
  assert.doesNotMatch(text('functions/index.js'),/sms-delivery-callback-handler|sms-delivery-callback-transaction-adapter/);
  assert.doesNotMatch(text('functions/package.json'),/"twilio"/);
});

test('contention guard releases once drains settled work and fails bounded on uncertainty',async()=>{
  const gate=createStartGate(),tracker=createStartedTracker();let entered=0;
  const first=tracker.track((async()=>{await gate.wait;entered+=1;return 'first';})());
  const second=tracker.track((async()=>{await gate.wait;entered+=1;return 'second';})());
  try{gate.release();assert.deepEqual((await settleStarted([first,second],1000)).sort(),['first','second']);}
  finally{gate.release();await tracker.drain(1000);}
  assert.equal(gate.released,true);assert.equal(entered,2);assert.equal(tracker.activeCount,0);
  const uncertain=createStartedTracker();uncertain.track(new Promise(()=>{}));
  await assert.rejects(uncertain.drain(2),error=>error?.uncertain===true);
});

test('strict classifier accepts only the exact seven-row completion or one fixed row failure',()=>{
  const rows=failed=>TITLES.map((title,index)=>`${index===failed?'not ok':'ok'} ${index+1} - ${title}`).join('\n')+'\n';
  const summary=(pass,fail,skipped=0)=>`# tests 7\n# pass ${pass}\n# fail ${fail}\n# skipped ${skipped}\n`;
  const pass=`${rows(-1)}# ${COMPLETE}\n${summary(7,0)}`;
  assert.deepEqual(classify(pass,0),{phase:'PASS',complete:true,valid:true});
  TITLES.forEach((title,index)=>assert.deepEqual(classify(`${rows(index)}# ${COMPLETE}\n${summary(6,1)}`,1),
    {phase:PHASES[index],complete:false,valid:true}));
  assert.equal(classify(pass,1).valid,false);
  assert.equal(classify(`${rows(-1)}# ${COMPLETE}\n# ${COMPLETE}\n${summary(7,0)}`,0).valid,false);
  assert.equal(classify(`not ok 1 - lookalike\n${rows(-1)}# ${COMPLETE}\n${summary(6,1)}`,1).valid,false);
  assert.equal(classify(summary(7,0),0).valid,false);
});

test('actual Node TAP fixture feeds the classifier end to end',()=>{
  const directory=fs.mkdtempSync(path.join(os.tmpdir(),'pal-p9-sms-classifier-'));
  try{
    const fixture=path.join(directory,'fixture.mjs'),stdout=path.join(directory,'stdout'),stderr=path.join(directory,'stderr');
    fs.writeFileSync(fixture,`import test,{after} from 'node:test';\n${JSON.stringify(TITLES)}.forEach(title=>test(title,()=>{}));\nafter(()=>process.stdout.write('${COMPLETE}\\n'));\n`,{flag:'wx'});
    const childEnv={...process.env};delete childEnv.NODE_TEST_CONTEXT;
    const child=spawnSync(process.execPath,['--test','--test-reporter=tap',fixture],{encoding:'utf8',env:childEnv});
    assert.equal(child.status,0);assert.deepEqual(classify(`${child.stdout}\n${child.stderr}`,0),{phase:'PASS',complete:true,valid:true});
    fs.writeFileSync(stdout,child.stdout,{flag:'wx'});fs.writeFileSync(stderr,child.stderr,{flag:'wx'});
    const result=spawnSync(process.execPath,[fileURLToPath(new URL('../tools/package9-sms-callback-phase-classifier.js',import.meta.url)),'0',stdout,stderr],{encoding:'utf8'});
    assert.equal(result.status,0);assert.equal(result.stderr,'');assert.equal(result.stdout,'PHASE=PASS;COMPLETE=1;VALID=1\n');
  }finally{fs.rmSync(directory,{recursive:true,force:true});}
});

test('shared runner exposes one literal SMS callback Firestore-only profile',()=>{
  const runner=text('tools/package9-factor-transaction-emulator-run.ps1');
  for(const value of ["[switch]$SmsCallback","demo-pal-package9-sms-callback",
    'firebase.package9.sms-callback-emulator.json','package9-sms-callback.emulator.test.mjs',
    'package9-sms-callback-phase-classifier.js','pal-package9-sms-callback-r01',
    '$ports = @(8102, 4422, 9150, 8285)',"'--only','firestore'",
    'pal-package9-sms-callback-runner-acl-failure-r01','pal-package9-sms-callback-runner-selftest-r01',
    'PACKAGE9_SMS_CALLBACK_EMULATOR_PASS','PACKAGE9_SMS_CALLBACK_CLEANUP_PASS',
    "'firebase.package9.sms-callback-emulator.json'='e485851e00f9f5db63521fa68fd7e924310f1550aed52061fdd99712e86330c3'",
    "'firestore.package9.sms-callback-demo.rules'='7bff2de50c73415a3b12a6783f42ff621b1b04803ffc4e2634e6ba68e5d655f9'",
    "'tests/security-emulator/package9-sms-callback.emulator.test.mjs'='d4bd83e6e2494aff0126c70336b46eeb2888ed4c8dfc63872a2cc47069ddcea3'",
    "'tests/security-emulator/package9-sms-callback-contention-guard.mjs'='0b8491b69f1273e1764536171c6ab4f7bb5203a28373d7c3aad4f3bd888043c5'",
    "'tests/security-emulator/package9-new-staff-mfa-preparation-guards.mjs'='ddf742a300929299027166f2be7a0bfaeb84021ed40321ddfd99c07a8a01bb4d'",
    "'functions/sms-delivery-callback-policy.js'='e477d02e476b35ec8f2cf077996e19a5117f4afe3512250c1c881070de5f6b50'",
    "'functions/sms-delivery-callback-handler.js'='400300f3b08fea2f7033d4da7fd6f33d9a3b081f4718416dda5b186107ea063e'",
    "'functions/sms-delivery-callback-transaction-adapter.js'='b4a0071e34e49e77dfe8bf11a0ce3aff80df83ea658e38ac070d4426f98eff8a'",
    "'tools/package9-sms-callback-phase-classifier.js'='7c19e6d109441738e8c3bb237a12da789105bbba30519dafcc739185393d4d62'"])
    assert.ok(runner.includes(value),value);
  assert.doesNotMatch(runner,/--only['",\s]+(?:functions|storage|auth)|firebase\s+(?:deploy|login|use)/i);
  assert.doesNotMatch(runner,/HASH_PENDING|STATIC_HASH_PENDING/);
});
