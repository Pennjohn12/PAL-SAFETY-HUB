import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const read=name=>fs.readFileSync(new URL(`../${name}`,import.meta.url));
const sha=name=>crypto.createHash('sha256').update(read(name)).digest('hex');
const runnerName='tools/package9-email-setup-emulator-run.ps1';
const runnerPath=fileURLToPath(new URL(`../${runnerName}`,import.meta.url));
const pwshPath='C:\\Users\\JVPAN\\.cache\\codex-runtimes\\codex-primary-runtime\\dependencies\\native\\powershell\\pwsh.exe';
const mainRoot='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-email-setup-outcome-r01';
const selfRoot='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-email-setup-outcome-runner-selftest-r01';
const aclRoot='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-email-setup-outcome-runner-acl-failure-r01';
const cleanEnv=()=>({...process.env,GCLOUD_PROJECT:'',GOOGLE_CLOUD_PROJECT:'',
  FIREBASE_PROJECT_ID:'',FIREBASE_CONFIG:'',FIRESTORE_EMULATOR_HOST:''});
const invoke=(args,env=cleanEnv())=>spawnSync(pwshPath,
  ['-NoLogo','-NoProfile','-NonInteractive','-File',runnerPath,...args],
  {encoding:'utf8',timeout:15_000,windowsHide:true,env});

test('fixed email setup profile pins every executable and safety input',()=>{
  const runner=read(runnerName).toString();
  assert.ok(runner.includes(sha('tests/package9-email-setup-runner-boundary.test.mjs')));
  const pinned={
    'firebase.package9.email-setup-emulator.json':'9c512a71f171ec46e3c6d2a2114aba78f45522cda9b745e42414e4c84a2ebb9d',
    'firestore.package9.factor-demo.rules':'7bff2de50c73415a3b12a6783f42ff621b1b04803ffc4e2634e6ba68e5d655f9',
    'tests/security-emulator/package9-email-setup.emulator.test.mjs':'8c89ddca2799b107892d0678283e466b0d2707305eace146d380c4bf4cdab2ed',
    'tests/security-emulator/package9-disabled-origin-finalization-fixture-lifecycle.mjs':'60661de59dc83b353d1b67a4043cb69f41bd5ae63c91a3420dcf0784c061a53f',
    'tests/security-emulator/package9-new-staff-mfa-preparation-guards.mjs':'ddf742a300929299027166f2be7a0bfaeb84021ed40321ddfd99c07a8a01bb4d',
    'tests/security-emulator/package9-recovery-delivery-fixture-safety.mjs':'33e7d07bcc07763b98c1800a766edcc54ce9c0d2ee69bd95c1459900d5f195e7',
    'tests/package9-email-setup-emulator-preparation-boundary.test.mjs':'d1b29c9e4d8c5c7ae1609d6bb99d3e971445eeaf6cc7bb42a7d8f790bff4e365',
    'tests/package9-email-setup-classifier.test.cjs':'22fac4a3b87c58128a2f5ef2f480e08dc8cd3487888928bc2b6b4f62cb73479f',
    'tools/package9-email-setup-phase-classifier.js':'04fee3e4ce890777b64892faa9fd5c820a62f11acdeed4b3643c62643ed54372',
    'functions-account-admin/new-staff-provenance-policy.js':'5d75d0f4d97af83119cafe681d5702a6210a461cf2e9820bf8c0f2f02fdaac76',
    'functions-account-admin/new-staff-email-setup-activation-policy.js':'53a21675dc5140ad5f00622b4ead038cf485edd3b08959a4c5dd7d82653c6ed8',
    'functions-account-admin/new-staff-email-setup-transaction-adapter.js':'874ba57e15ecdaf4fc198ac081b99d1ffe10326ad0f1ef6521212899e6fe5105',
    'functions-account-admin/new-staff-email-setup-firestore-store.js':'59bee45a271b1dddd8dd5cd1936b26cf11bea1e85a5254012c5f78a339a07a75',
    'functions-account-admin/new-staff-email-setup-activation-outcome-policy.js':'e142f2802095cff0dfe590c64c9b545f91a927490cdbf12dba5287e8906a2d1e',
    'functions-account-admin/new-staff-email-setup-activation-outcome-transaction-adapter.js':'6ca574cd5a0516bf2022ad3d90038fd2eee0dda6ce6ae163fbdd96308d629521',
    'functions-account-admin/new-staff-email-setup-activation-outcome-firestore-store.js':'0709b6dd688de35e7d94f0cffc8df544d466a532ddd9d04ffbb29849516db641',
    'functions-account-admin/new-staff-create-receipt-transaction-adapter.js':'d80ad8e98ad89ed75956cd0a63265834517c61987121f7b6d9f5ed79bae72bfc',
    'functions-account-admin/new-staff-create-receipt-firestore-store.js':'467ef89cec0d291062cc6338cb5a4fa0cd22ce9a2ff90265036077330d69c05e',
    'functions-account-admin/new-staff-email-setup-invitation-issue-coordinator.js':'38d252836a69fb2020a8b42fbbe3464fd67da5314d6ab30a0098e66c8b0ae718',
    'functions-account-admin/new-staff-email-setup-invitation-possession-policy.js':'01fcee52583a9542d269be4aef8c5f1412e43afa6fac99f6cd0918b12606880b',
    'functions-account-admin/new-staff-email-setup-invitation-possession-adapter.js':'c5383e35e5ed0720047cebf2881e1c434c43cb4874a69f788f221f7b52a4e0a0',
    'functions-account-admin/new-staff-email-setup-invitation-possession-firestore-store.js':'9b81f8e296baf3a3f89cf9da7fced2137e05865b6875eb639a5a6413b3f58085',
    'tools/package9-factor-emulator-deps/package.json':'f9884f296d7f7d702155fb9026eb5c7925f29b42e1c9216a35703d885bb092fc',
    'tools/package9-factor-emulator-deps/pnpm-lock.yaml':'483547d6b37b5c6735fb71ca2a2762ebd4208de88a914d498db13eefd7cd4bf8',
    'tools/package9-factor-firestore-preflight.cjs':'840f87215d42dda43617a68d3264b659633c1e6c53c3bf69b159f61f1f1ce61b'};
  for(const [name,hash] of Object.entries(pinned)){
    assert.equal(sha(name),hash,name);assert.ok(runner.includes(name)&&runner.includes(hash),name);
  }
  for(const value of ['demo-pal-package9-email-setup-outcome','127.0.0.1:8098',
    '4418','9150','8285',"'--only','firestore'",'Require-EmailSetupInheritedEnvironment',
    'Initialize-SecureWorkspace','Remove-ExactArtifacts','Stop-ExactTree','Wait-CopyTasks',
    '201096952','192441a9d27da813bada974bb88b4cf64d37a9589ed37f204374d411ca5ce07f'])
    assert.ok(runner.includes(value),value);
  assert.match(runner,/^param\(\[switch\]\$SelfTest, \[switch\]\$AclFailureSelfTest, \[switch\]\$StartupSelfTest\)/);
  assert.match(runner,/\$EmailSetup = \$true/);
  assert.match(runner,/Require-RunnerSecurityContract/);
  assert.match(runner,/Microsoft\.PowerShell\.Security/);
  assert.doesNotMatch(runner,/Import-Module|AllowClobber|WindowsPowerShell\\v1\.0/);
  assert.doesNotMatch(runner.split('\n')[0],/\[string\]\$Project|\[string\]\$Config|\[string\]\$Command/i);
});

test('exact pwsh startup contract passes and touches no fixed root',()=>{
  for(const root of [mainRoot,selfRoot,aclRoot])assert.equal(fs.existsSync(root),false);
  const result=invoke(['-StartupSelfTest']);assert.equal(result.status,0,result.stderr);
  assert.equal(result.stderr,'');
  assert.equal(result.stdout.trim(),
    'PACKAGE9_EMAIL_SETUP_STARTUP_SELFTEST_PASS');
  for(const root of [mainRoot,selfRoot,aclRoot])assert.equal(fs.existsSync(root),false);
});

test('wrong inherited project or host stops before workspace creation',()=>{
  for(const inherited of [{FIRESTORE_EMULATOR_HOST:'127.0.0.1:9999'},
    {GCLOUD_PROJECT:'wrong-project'},{FIREBASE_CONFIG:'{"projectId":"wrong-project"}'}]){
    assert.equal(fs.existsSync(mainRoot),false);
    const result=invoke([],{...cleanEnv(),...inherited});
    assert.equal(result.status,1,result.stderr);
    assert.match(result.stdout,/DIAG_RUNNER_STAGE=TEMP_ABSENCE/);
    assert.match(result.stdout,/DIAG_RUNNER_REASON=PROVENANCE/);
    assert.match(result.stdout,/PACKAGE9_EMAIL_SETUP_EMULATOR_FAIL/);
    assert.equal(fs.existsSync(mainRoot),false);
  }
});

test('pre-existing exact main root is preserved byte-for-byte',()=>{
  assert.equal(fs.existsSync(mainRoot),false);fs.mkdirSync(mainRoot);
  const sentinel=`${mainRoot}\\sentinel.bin`,bytes=Buffer.from([0,1,2,127,255]);
  fs.writeFileSync(sentinel,bytes,{flag:'wx'});
  try{const result=invoke([]);assert.equal(result.status,1,result.stderr);
    assert.match(result.stdout,/DIAG_RUNNER_REASON=PROVENANCE/);
    assert.deepEqual(fs.readFileSync(sentinel),bytes);
  }finally{fs.unlinkSync(sentinel);fs.rmdirSync(mainRoot);}
});

test('bounded process and ACL failure self-tests leave no roots',()=>{
  assert.equal(fs.existsSync(selfRoot),false);assert.equal(fs.existsSync(aclRoot),false);
  const result=invoke(['-SelfTest']);assert.equal(result.status,0,result.stderr);
  assert.equal(result.stdout.trim(),'PACKAGE9_EMAIL_SETUP_RUNNER_SELFTEST_PASS');
  assert.equal(fs.existsSync(selfRoot),false);
  const acl=invoke(['-AclFailureSelfTest']);assert.equal(acl.status,0,acl.stderr);
  assert.equal(acl.stdout.trim(),'PACKAGE9_EMAIL_SETUP_ACL_FAILURE_SELFTEST_PASS');
  assert.equal(fs.existsSync(aclRoot),false);
});
