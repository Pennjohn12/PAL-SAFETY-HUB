import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const read=name=>fs.readFileSync(new URL(`../${name}`,import.meta.url));
const sha=name=>crypto.createHash('sha256').update(read(name)).digest('hex');
const runnerName='tools/package9-reservation-emulator-run.ps1';
const runnerPath=fileURLToPath(new URL(`../${runnerName}`,import.meta.url));
const mainRoot='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-reservation-r01';
const selfRoot='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-reservation-runner-selftest-r01';
const aclRoot='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-reservation-runner-acl-failure-r01';
const cleanEnv=()=>({...process.env,GCLOUD_PROJECT:'',GOOGLE_CLOUD_PROJECT:'',
  FIREBASE_PROJECT_ID:'',FIREBASE_CONFIG:'',FIRESTORE_EMULATOR_HOST:''});
const invoke=(args,env=cleanEnv())=>spawnSync('powershell.exe',
  ['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',runnerPath,...args],
  {encoding:'utf8',timeout:15_000,windowsHide:true,env});

test('fixed local profile pins all executable and safety inputs',()=>{
  const runner=read(runnerName).toString();
  assert.ok(runner.includes(sha('tests/package9-reservation-runner-boundary.test.mjs')));
  const pinned={
    'firebase.package9.reservation-emulator.json':'c45a53ce3a9ece878497054a43e94b885ba21a705f356d0c505e038bf0fb1869',
    'firestore.package9.factor-demo.rules':'7bff2de50c73415a3b12a6783f42ff621b1b04803ffc4e2634e6ba68e5d655f9',
    'tests/security-emulator/package9-reservation.emulator.test.mjs':'7a1a7deece8435bf35b08ff46c05b39dbd284d9a975765bc8477e9f72d73ead3',
    'tests/security-emulator/package9-reservation-fixture-safety.mjs':'6690c68e2014e7d54a2585dcd0b1815a521b003efd68e17e73ce76a3d32773da',
    'tests/security-emulator/package9-new-staff-mfa-preparation-guards.mjs':'ddf742a300929299027166f2be7a0bfaeb84021ed40321ddfd99c07a8a01bb4d',
    'tests/security-emulator/package9-recovery-delivery-fixture-safety.mjs':'33e7d07bcc07763b98c1800a766edcc54ce9c0d2ee69bd95c1459900d5f195e7',
    'tests/package9-reservation-emulator-preparation-boundary.test.mjs':'78b67dcb3ef523bbc360166788b6ad4ebca4e6d3eb275d668ed981f073711fe5',
    'tests/package9-reservation-classifier.test.cjs':'6ac7521d20909526378d9f7f46ecedf31ff2f78f80bd73f8b56bee490d405483',
    'tools/package9-reservation-phase-classifier.js':'71e148e374d7078f5367e56dae68724be5a8bc5bba6817b778516e6830f0d04c',
    'functions-account-admin/new-staff-reservation-firestore-adapter.js':'645f2c5660c8a06f74dea1471d773bfc62e1f76a91c0a43ec288261f25b41b2a',
    'functions-account-admin/new-staff-provenance-policy.js':'291ebde03edb6c2891a948a1f01c0e8a10b6be0eb7f1ec859a20ba8e9ba53a8e',
    'tools/package9-factor-emulator-deps/package.json':'f9884f296d7f7d702155fb9026eb5c7925f29b42e1c9216a35703d885bb092fc',
    'tools/package9-factor-emulator-deps/pnpm-lock.yaml':'483547d6b37b5c6735fb71ca2a2762ebd4208de88a914d498db13eefd7cd4bf8',
    'tools/package9-factor-firestore-preflight.cjs':'840f87215d42dda43617a68d3264b659633c1e6c53c3bf69b159f61f1f1ce61b'
  };
  for(const [name,hash] of Object.entries(pinned)){
    assert.equal(sha(name),hash,name);
    assert.ok(runner.includes(name)&&runner.includes(hash),name);
  }
  for(const value of ['demo-pal-package9-reservation','127.0.0.1:8095','4415','9150','8285',
    "'--only','firestore'",'Require-QInheritedEnvironment','Initialize-SecureWorkspace',
    'Remove-ExactArtifacts','Stop-ExactTree','Wait-CopyTasks','201096952',
    '192441a9d27da813bada974bb88b4cf64d37a9589ed37f204374d411ca5ce07f'])
    assert.ok(runner.includes(value),value);
  assert.match(runner,/^param\(\[switch\]\$SelfTest, \[switch\]\$AclFailureSelfTest\)/);
  assert.match(runner,/\$Reservation = \$true/);
  assert.doesNotMatch(runner.split('\n')[0],/\[string\]\$Project|\[string\]\$Config|\[string\]\$Command/i);
  const config=JSON.parse(read('firebase.package9.reservation-emulator.json'));
  assert.deepEqual(config.emulators.firestore,{host:'127.0.0.1',port:8095});
  assert.deepEqual(config.emulators.hub,{host:'127.0.0.1',port:4415});
  assert.equal(config.emulators.ui.enabled,false);
  for(const service of ['auth','functions','storage'])assert.equal(Object.hasOwn(config.emulators,service),false);
});

test('wrong inherited project or host stops before workspace creation',()=>{
  for(const inherited of [{FIRESTORE_EMULATOR_HOST:'127.0.0.1:9999'},
    {GCLOUD_PROJECT:'wrong-project'},{FIREBASE_CONFIG:'{"projectId":"wrong-project"}'}]){
    assert.equal(fs.existsSync(mainRoot),false);
    const result=invoke([],{...cleanEnv(),...inherited});
    assert.equal(result.status,1,result.stderr);
    assert.match(result.stdout,/DIAG_RUNNER_STAGE=TEMP_ABSENCE/);
    assert.match(result.stdout,/DIAG_RUNNER_REASON=PROVENANCE/);
    assert.match(result.stdout,/PACKAGE9_RESERVATION_EMULATOR_FAIL/);
    assert.equal(fs.existsSync(mainRoot),false);
  }
});

test('pre-existing exact main root is preserved byte-for-byte',()=>{
  assert.equal(fs.existsSync(mainRoot),false);
  fs.mkdirSync(mainRoot);
  const sentinel=`${mainRoot}\\sentinel.bin`,bytes=Buffer.from([0,1,2,127,255]);
  fs.writeFileSync(sentinel,bytes,{flag:'wx'});
  try{
    const result=invoke([]);
    assert.equal(result.status,1,result.stderr);
    assert.match(result.stdout,/DIAG_RUNNER_REASON=PROVENANCE/);
    assert.match(result.stdout,/PACKAGE9_RESERVATION_EMULATOR_FAIL/);
    assert.deepEqual(fs.readFileSync(sentinel),bytes);
  }finally{
    fs.unlinkSync(sentinel);
    fs.rmdirSync(mainRoot);
  }
});

test('dedicated bounded process and ACL failure self-tests leave no roots',()=>{
  assert.equal(fs.existsSync(selfRoot),false);
  assert.equal(fs.existsSync(aclRoot),false);
  const result=invoke(['-SelfTest']);
  assert.equal(result.status,0,result.stderr);
  assert.equal(result.stdout.trim(),'PACKAGE9_RESERVATION_RUNNER_SELFTEST_PASS');
  assert.equal(fs.existsSync(selfRoot),false);
  const acl=invoke(['-AclFailureSelfTest']);
  assert.equal(acl.status,0,acl.stderr);
  assert.equal(acl.stdout.trim(),'PACKAGE9_RESERVATION_ACL_FAILURE_SELFTEST_PASS');
  assert.equal(fs.existsSync(aclRoot),false);
});
