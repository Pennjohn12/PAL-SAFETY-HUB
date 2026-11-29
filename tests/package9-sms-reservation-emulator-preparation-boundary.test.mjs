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
import {bounded,observeStarted,settleStarted} from './security-emulator/package9-new-staff-mfa-preparation-guards.mjs';

const require=createRequire(import.meta.url);
const {COMPLETE,PHASES,TITLES,classify}=require('../tools/package9-sms-reservation-phase-classifier');
const root=new URL('../',import.meta.url),read=name=>fs.readFileSync(new URL(name,root));
const text=name=>read(name).toString('utf8'),digest=value=>crypto.createHash('sha256').update(value).digest('hex');

test('reservation matrix pins one exact Firestore-only source closure',()=>{
  const expected={
    'functions/sms-prepared-reservation.js':'3cf015e2fb081e99fc7df2789f0a5518feeedbd472b9b1fbae72081f571429bc',
    'functions/sms-preparation-facade.js':'5a2feffce11da88ee030a588c5566ea2d8e3702971e68f9b533ad7c0d2ff4156',
    'functions/sms-trusted-preparation-policy.js':'05b40fc3cae593e663658528293bc4e585da49bccfcc3767ad949656788a9461',
    'functions/sms-trusted-preparation-adapter.js':'3fcc481b5a99f4f1be694491e9293cb1382bf0650fcb590dcc7f3ce9479ce3c7',
    'functions/sms-send-callback-reconciliation.js':'71100f596c47c03747c573a8d356b3dc44c1a341762b6f26caaf55d211b7321a',
    'functions/sms-send-callback-composition.js':'90aef6a430bbaad01e08394f93a737f69d70a69d39e6c3824f4027c075eb237b',
    'functions/sms-delivery-callback-policy.js':'e477d02e476b35ec8f2cf077996e19a5117f4afe3512250c1c881070de5f6b50',
    'functions/sms-delivery-callback-handler.js':'400300f3b08fea2f7033d4da7fd6f33d9a3b081f4718416dda5b186107ea063e',
    'functions/sms-delivery-callback-transaction-adapter.js':'b4a0071e34e49e77dfe8bf11a0ce3aff80df83ea658e38ac070d4426f98eff8a',
    'tests/security-emulator/package9-sms-callback-contention-guard.mjs':'0b8491b69f1273e1764536171c6ab4f7bb5203a28373d7c3aad4f3bd888043c5',
    'tests/security-emulator/package9-new-staff-mfa-preparation-guards.mjs':'ddf742a300929299027166f2be7a0bfaeb84021ed40321ddfd99c07a8a01bb4d',
    'tools/package9-factor-emulator-deps/package.json':'f9884f296d7f7d702155fb9026eb5c7925f29b42e1c9216a35703d885bb092fc',
    'tools/package9-factor-emulator-deps/pnpm-lock.yaml':'483547d6b37b5c6735fb71ca2a2762ebd4208de88a914d498db13eefd7cd4bf8',
    'tools/package9-factor-firestore-preflight.cjs':'840f87215d42dda43617a68d3264b659633c1e6c53c3bf69b159f61f1f1ce61b',
    'firebase.package9.sms-reservation-emulator.json':'fb4dc4bc840accb4cc265e9c560cd393f7f99724f2516c0e86021e97326ef70c',
    'firestore.package9.sms-reservation-demo.rules':'7bff2de50c73415a3b12a6783f42ff621b1b04803ffc4e2634e6ba68e5d655f9',
    'tests/security-emulator/package9-sms-reservation.emulator.test.mjs':'b0a778299dfac5179ef73cb4c9181788ff60e33a2912cf08e233cf1cd29709da',
    'tools/package9-sms-reservation-phase-classifier.js':'d0b80c0a41f676e8111beb46b07029249960e881b3a40f1ebd63208ec2062433'
  };
  for(const [name,hash] of Object.entries(expected))assert.equal(digest(read(name)),hash,name);
  const config=JSON.parse(text('firebase.package9.sms-reservation-emulator.json'));
  assert.equal(config.firestore.rules,'firestore.package9.sms-reservation-demo.rules');
  assert.deepEqual(config.emulators.firestore,{host:'127.0.0.1',port:8103});
  assert.deepEqual(config.emulators.hub,{host:'127.0.0.1',port:4423});
  assert.equal(config.emulators.ui.enabled,false);assert.equal(config.emulators.singleProjectMode,true);
  assert.deepEqual(Object.keys(config).sort(),['emulators','firestore']);
});

test('matrix uses actual store adapter callback path exact manifest and bounded gates',()=>{
  const matrix=text('tests/security-emulator/package9-sms-reservation.emulator.test.mjs');
  for(const value of ['createSmsPreparedReservationStore','createSmsTrustedPreparationAdapter',
    'createSmsDeliveryCallbackTransactionAdapter','createSmsSendCallbackComposition','createSmsSendCallbackReconciler',
    "projectId='demo-pal-package9-sms-reservation'","host='127.0.0.1:8103'",'createStartGate','tracker.drain(20000)',
    "expectedPaths.length,39","owned.size,28",'fixtureOwner','actorUidHash','serverTimestamp()',
    'dispatchStartedAt.toMillis','providerAcceptedAt.toMillis','PAL_PACKAGE9_SMS_RESERVATION_MATRIX_COMPLETE'])assert.ok(matrix.includes(value),value);
  assert.match(matrix,/for\(const full of expectedPaths\)assert\.equal\(\(await ref\(full\)\.get\(\)\)\.exists,false,full\)/);
  assert.match(matrix,/requests\.slice\(1,4\)/);assert.match(matrix,/const request=requests\[12\]/);
  assert.equal((matrix.match(/const request=requests\[12\]/g)||[]).length,1);
  assert.doesNotMatch(matrix,/\bfetch\s*\(|https\.request|twilio\.com\/2010|TWILIO_AUTH_TOKEN|SERVICE_ACCOUNT|GOOGLE_APPLICATION_CREDENTIALS/);
  assert.doesNotMatch(text('functions/index.js'),/sms-prepared-reservation|sms-trusted-preparation-adapter/);
});

test('outside-transaction start gate drains all started work and fails bounded uncertainty',async()=>{
  const gate=createStartGate(),tracker=createStartedTracker();let entered=0;
  const operations=[1,2].map(value=>tracker.track((async()=>{await gate.wait;entered++;return value;})()));
  try{gate.release();assert.deepEqual(await settleStarted(operations,1000),[1,2]);}
  finally{gate.release();await tracker.drain(1000);}
  assert.equal(entered,2);assert.equal(tracker.activeCount,0);
  const uncertain=createStartedTracker();uncertain.track(new Promise(()=>{}));
  await assert.rejects(uncertain.drain(2),error=>error?.uncertain===true);
});

test('provider-entry wait observes an early rejected claim and always permits bounded drain',async()=>{
  const tracker=createStartedTracker(),never=new Promise(()=>{});
  const dispatch=observeStarted(tracker.track(Promise.reject(Error('synthetic claim rejection'))));
  const first=await bounded(Promise.race([never,dispatch.then(outcome=>({outcome}))]),1000);
  assert.equal(first.outcome.status,'rejected');assert.equal(first.outcome.reason.message,'synthetic claim rejection');
  await tracker.drain(1000);assert.equal(tracker.activeCount,0);
});

test('all-settled tracking retains an early rejection until its pending sibling drains',async()=>{
  const tracker=createStartedTracker();let release,siblingSettled=false;
  const sibling=new Promise(resolve=>{release=()=>{siblingSettled=true;resolve('settled');};});
  const operations=[tracker.track(Promise.reject(Error('early'))),tracker.track(sibling)];
  const observed=bounded(Promise.allSettled(operations),1000);await Promise.resolve();assert.equal(siblingSettled,false);assert.equal(tracker.activeCount,1);
  release();const settled=await observed;assert.equal(settled[0].status,'rejected');assert.equal(settled[1].status,'fulfilled');
  await tracker.drain(1000);assert.equal(tracker.activeCount,0);
});

test('strict classifier accepts exact ten rows and maps each one-row failure',()=>{
  const rows=failed=>TITLES.map((title,index)=>`${index===failed?'not ok':'ok'} ${index+1} - ${title}`).join('\n')+'\n';
  const summary=(pass,fail,skipped=0)=>`# tests 10\n# pass ${pass}\n# fail ${fail}\n# skipped ${skipped}\n`;
  const pass=`${rows(-1)}# ${COMPLETE}\n${summary(10,0)}`;
  assert.deepEqual(classify(pass,0),{phase:'PASS',complete:true,valid:true});
  TITLES.forEach((_,index)=>assert.deepEqual(classify(`${rows(index)}# ${COMPLETE}\n${summary(9,1)}`,1),
    {phase:PHASES[index],complete:false,valid:true}));
  for(const malformed of [pass.replace('ok 1','ok 2'),`${pass}# ${COMPLETE}\n`,summary(10,0)])assert.equal(classify(malformed,0).valid,false);
});

test('actual Node TAP fixture feeds reservation classifier end to end',()=>{
  const directory=fs.mkdtempSync(path.join(os.tmpdir(),'pal-p9-res-classifier-'));
  try{const fixture=path.join(directory,'fixture.mjs'),stdout=path.join(directory,'stdout'),stderr=path.join(directory,'stderr');
    fs.writeFileSync(fixture,`import test,{after} from 'node:test';\n${JSON.stringify(TITLES)}.forEach(title=>test(title,()=>{}));\nafter(()=>process.stdout.write('${COMPLETE}\\n'));\n`,{flag:'wx'});
    const env={...process.env};delete env.NODE_TEST_CONTEXT;const child=spawnSync(process.execPath,['--test','--test-reporter=tap',fixture],{encoding:'utf8',env});
    assert.equal(child.status,0);fs.writeFileSync(stdout,child.stdout,{flag:'wx'});fs.writeFileSync(stderr,child.stderr,{flag:'wx'});
    const result=spawnSync(process.execPath,[fileURLToPath(new URL('../tools/package9-sms-reservation-phase-classifier.js',import.meta.url)),'0',stdout,stderr],{encoding:'utf8'});
    assert.equal(result.status,0);assert.equal(result.stderr,'');assert.equal(result.stdout,'PHASE=PASS;COMPLETE=1;VALID=1\n');
  }finally{fs.rmSync(directory,{recursive:true,force:true});}
});

test('shared runner exposes one literal closed SMS reservation profile',()=>{
  const runner=text('tools/package9-factor-transaction-emulator-run.ps1');
  for(const value of ["[switch]$SmsReservation",'demo-pal-package9-sms-reservation','firebase.package9.sms-reservation-emulator.json',
    'package9-sms-reservation.emulator.test.mjs','package9-sms-reservation-phase-classifier.js','pal-package9-sms-reservation-r01',
    '$ports = @(8103, 4423, 9150, 8285)',"'--only','firestore'",'pal-package9-sms-reservation-runner-acl-failure-r01',
    'pal-package9-sms-reservation-runner-selftest-r01','PACKAGE9_SMS_RESERVATION_EMULATOR_PASS','PACKAGE9_SMS_RESERVATION_CLEANUP_PASS',
    'DIAG_SMS_RESERVATION_PHASE='])assert.ok(runner.includes(value),value);
  assert.doesNotMatch(runner,/--only['",\s]+(?:functions|storage|auth)|firebase\s+(?:deploy|login|use)/i);
  assert.doesNotMatch(runner,/PLACEHOLDER|HASH_PENDING|STATIC_HASH_PENDING/);
});

test('reservation profile preserves pre-existing roots and rejects inherited drift before creation',()=>{
  const runner=fileURLToPath(new URL('../tools/package9-factor-transaction-emulator-run.ps1',import.meta.url));
  const cases=[
    ['C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-sms-reservation-r01',['-SmsReservation'],'PACKAGE9_SMS_RESERVATION_EMULATOR_FAIL'],
    ['C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-sms-reservation-runner-selftest-r01',['-SmsReservation','-SelfTest'],'PACKAGE9_SMS_RESERVATION_RUNNER_SELFTEST_FAIL']
  ];
  for(const [directory,args,marker] of cases){
    const preExisting=fs.existsSync(directory);
    if(!preExisting)fs.mkdirSync(directory);
    const sentinel=path.join(directory,'sentinel.bin'),bytes=Buffer.from([0,1,127,255]);
    if(!preExisting)fs.writeFileSync(sentinel,bytes,{flag:'wx'});
    try{const result=spawnSync('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',runner,...args],{encoding:'utf8',windowsHide:true,timeout:15000});
      assert.equal(result.status,1);assert.equal(result.stderr,'');assert.ok(result.stdout.includes(marker));
      if(preExisting)assert.equal(fs.existsSync(directory),true);else assert.deepEqual(fs.readFileSync(sentinel),bytes);}
    finally{if(!preExisting){fs.unlinkSync(sentinel);fs.rmdirSync(directory);}}}
  const main=cases[0][0],mainPreExisting=fs.existsSync(main),env={...process.env,FIRESTORE_EMULATOR_HOST:'127.0.0.1:65534'};
  const drift=spawnSync('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',runner,'-SmsReservation'],{encoding:'utf8',windowsHide:true,timeout:15000,env});
  assert.equal(drift.status,1);assert.equal(drift.stderr,'');assert.equal(fs.existsSync(main),mainPreExisting);
  assert.match(drift.stdout,/DIAG_RUNNER_STAGE=TEMP_ABSENCE/);assert.match(drift.stdout,/DIAG_RUNNER_REASON=PROVENANCE/);
  assert.match(drift.stdout,/PACKAGE9_SMS_RESERVATION_CLEANUP_PASS/);
});
