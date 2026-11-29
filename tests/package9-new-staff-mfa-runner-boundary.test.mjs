import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const read=name=>fs.readFileSync(new URL(`../${name}`,import.meta.url));
const sha=name=>crypto.createHash('sha256').update(read(name)).digest('hex');
const runnerName='tools/package9-new-staff-mfa-emulator-run.ps1';
const runnerPath=fileURLToPath(new URL(`../${runnerName}`,import.meta.url));
const mainRoot='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-new-staff-mfa-r01';
const selfRoot='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-new-staff-mfa-runner-selftest-r01';
const aclRoot='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-new-staff-mfa-runner-acl-failure-r01';
const cleanEnv=()=>({...process.env,GCLOUD_PROJECT:'',GOOGLE_CLOUD_PROJECT:'',
  FIREBASE_PROJECT_ID:'',FIREBASE_CONFIG:'',FIRESTORE_EMULATOR_HOST:''});
const invoke=(args,env=cleanEnv())=>spawnSync('powershell.exe',
  ['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',runnerPath,...args],
  {encoding:'utf8',timeout:15_000,windowsHide:true,env});

test('fixed local profile pins all executable and safety inputs',()=>{
  const runner=read(runnerName).toString();
  assert.ok(runner.includes(sha('tests/package9-new-staff-mfa-runner-boundary.test.mjs')));
  const pinned={
    'firebase.package9.new-staff-mfa-emulator.json':'cdd31a9b0decb09392d124be73e8888c3133e3f92ddbbbfa787057a3a46e1a01',
    'firestore.package9.factor-demo.rules':'7bff2de50c73415a3b12a6783f42ff621b1b04803ffc4e2634e6ba68e5d655f9',
    'tests/security-emulator/package9-new-staff-mfa.emulator.test.mjs':'a3d2516b151ba43ad2c2c1518d227223eba17ff1cfb312c92088f26c18a0aca0',
    'tests/security-emulator/package9-new-staff-mfa-preparation-guards.mjs':'ddf742a300929299027166f2be7a0bfaeb84021ed40321ddfd99c07a8a01bb4d',
    'tests/security-emulator/package9-recovery-delivery-fixture-safety.mjs':'33e7d07bcc07763b98c1800a766edcc54ce9c0d2ee69bd95c1459900d5f195e7',
    'tests/package9-new-staff-emulator-preparation-boundary.test.mjs':'b5bdf4580a3e2d17ff961603d06161ba61d3bd00692cb7334bf4f4dab4982b55',
    'tests/package9-new-staff-mfa-classifier.test.cjs':'ac0b3dcab5e1c6ef14c0973c12df50d3c7326e8768ce702fc85903eca1bb96b5',
    'tools/package9-new-staff-mfa-phase-classifier.js':'b5069d3377f4aad0aae13894953e13cf1fabe6595ff02de3c36ff16b2379aaca',
    'functions-account-admin/new-staff-mfa-completion-transaction-adapter.js':'ec557e1b1b7b2a6a24afbfebeafe41b6e3e574bb4193546b4f607c2f7cc66232',
    'functions-account-admin/new-staff-mfa-completion-firestore-store.js':'552f2f4fb36b1aa027cbc8d9e3da7946e99222f54dd05b246a98c6273fd6fa14',
    'functions-account-admin/new-staff-mfa-completion-policy.js':'53c81b9a17a2f51b847d0449650356f2f3399a80feceb4b419126d840ad0bebf',
    'functions-account-admin/privileged-role-setup-invitation-policy.js':'4f2e2b999454b8aa556fb0d7ad59f8351544220b8ad447efa3d4d1b74843a78a',
    'functions-account-admin/new-staff-provenance-policy.js':'00feebf8285748b55af5c185c9a960ddd77c9631d500c444d121724a29e3f0a4',
    'tools/package9-factor-emulator-deps/package.json':'f9884f296d7f7d702155fb9026eb5c7925f29b42e1c9216a35703d885bb092fc',
    'tools/package9-factor-emulator-deps/pnpm-lock.yaml':'483547d6b37b5c6735fb71ca2a2762ebd4208de88a914d498db13eefd7cd4bf8',
    'tools/package9-factor-firestore-preflight.cjs':'840f87215d42dda43617a68d3264b659633c1e6c53c3bf69b159f61f1f1ce61b'
  };
  for(const [name,hash] of Object.entries(pinned)){
    assert.equal(sha(name),hash,name);
    assert.ok(runner.includes(name)&&runner.includes(hash),name);
  }
  for(const value of ['demo-pal-package9-new-staff-mfa','127.0.0.1:8093','4413','9150','8285',
    "'--only','firestore'",'Require-QInheritedEnvironment','Initialize-SecureWorkspace',
    'Remove-ExactArtifacts','Stop-ExactTree','Wait-CopyTasks','201096952',
    '192441a9d27da813bada974bb88b4cf64d37a9589ed37f204374d411ca5ce07f'])
    assert.ok(runner.includes(value),value);
  assert.match(runner,/^param\(\[switch\]\$SelfTest, \[switch\]\$AclFailureSelfTest\)/);
  assert.match(runner,/\$RecoveryDelivery = \$true/);
  assert.doesNotMatch(runner.split('\n')[0],/\[string\]\$Project|\[string\]\$Config|\[string\]\$Command/i);
  const config=JSON.parse(read('firebase.package9.new-staff-mfa-emulator.json'));
  assert.deepEqual(config.emulators.firestore,{host:'127.0.0.1',port:8093});
  assert.deepEqual(config.emulators.hub,{host:'127.0.0.1',port:4413});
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
    assert.match(result.stdout,/PACKAGE9_NEW_STAFF_MFA_EMULATOR_FAIL/);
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
    assert.match(result.stdout,/PACKAGE9_NEW_STAFF_MFA_EMULATOR_FAIL/);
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
  assert.equal(result.stdout.trim(),'PACKAGE9_NEW_STAFF_MFA_RUNNER_SELFTEST_PASS');
  assert.equal(fs.existsSync(selfRoot),false);
  const acl=invoke(['-AclFailureSelfTest']);
  assert.equal(acl.status,0,acl.stderr);
  assert.equal(acl.stdout.trim(),'PACKAGE9_NEW_STAFF_MFA_ACL_FAILURE_SELFTEST_PASS');
  assert.equal(fs.existsSync(aclRoot),false);
});
