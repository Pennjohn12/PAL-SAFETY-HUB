import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const read=name=>fs.readFileSync(new URL(`../${name}`,import.meta.url));
const sha=name=>crypto.createHash('sha256').update(read(name)).digest('hex');
const runnerName='tools/package9-disabled-origin-finalization-emulator-run.ps1';
const runnerPath=fileURLToPath(new URL(`../${runnerName}`,import.meta.url));
const pwshPath='C:\\Users\\JVPAN\\.cache\\codex-runtimes\\codex-primary-runtime\\dependencies\\native\\powershell\\pwsh.exe';
const mainRoot='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-disabled-origin-finalization-r01';
const selfRoot='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-disabled-origin-finalization-runner-selftest-r01';
const aclRoot='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-disabled-origin-finalization-runner-acl-failure-r01';
const cleanEnv=()=>({...process.env,GCLOUD_PROJECT:'',GOOGLE_CLOUD_PROJECT:'',
  FIREBASE_PROJECT_ID:'',FIREBASE_CONFIG:'',FIRESTORE_EMULATOR_HOST:''});
const invoke=(args,env=cleanEnv())=>spawnSync(pwshPath,
  ['-NoLogo','-NoProfile','-NonInteractive','-File',runnerPath,...args],
  {encoding:'utf8',timeout:15_000,windowsHide:true,env});

test('fixed finalization profile pins every executable and safety input',()=>{
  const runner=read(runnerName).toString();
  assert.ok(runner.includes(sha('tests/package9-disabled-origin-finalization-runner-boundary.test.mjs')));
  const pinned={
    'firebase.package9.disabled-origin-finalization-emulator.json':'115e72ac4b83a19b7292d758be42a1943a622b3cba6fc46a96af9dee157ae909',
    'firestore.package9.factor-demo.rules':'7bff2de50c73415a3b12a6783f42ff621b1b04803ffc4e2634e6ba68e5d655f9',
    'tests/security-emulator/package9-disabled-origin-finalization.emulator.test.mjs':'0ef189371877b171019446308de5a41d34db43d4d489d0c79b4d16245c3946bc',
    'tests/security-emulator/package9-disabled-origin-finalization-fixture-lifecycle.mjs':'60661de59dc83b353d1b67a4043cb69f41bd5ae63c91a3420dcf0784c061a53f',
    'tests/security-emulator/package9-new-staff-mfa-preparation-guards.mjs':'ddf742a300929299027166f2be7a0bfaeb84021ed40321ddfd99c07a8a01bb4d',
    'tests/security-emulator/package9-recovery-delivery-fixture-safety.mjs':'33e7d07bcc07763b98c1800a766edcc54ce9c0d2ee69bd95c1459900d5f195e7',
    'tests/package9-disabled-origin-finalization-emulator-preparation-boundary.test.mjs':'9495b96717b884261e418f92f623fce78b384f392c6f1619881c7c8501f5e31e',
    'tests/package9-disabled-origin-finalization-classifier.test.cjs':'60226bc1d87899ae7ed65a8a109e56fa2fddf2b2813bad62302e7798e6226903',
    'tools/package9-disabled-origin-finalization-phase-classifier.js':'dbe48da71e508088d9379db6ae8041a33e34cc023ed90f5698b6dc910ee2e9c5',
    'functions-account-admin/new-staff-provenance-policy.js':'291ebde03edb6c2891a948a1f01c0e8a10b6be0eb7f1ec859a20ba8e9ba53a8e',
    'functions-account-admin/new-staff-disabled-origin-finalization-transaction-adapter.js':'1581b1cd40fd542a1005d7882a4df968ada9584d0e417c003f7ddda9566271ee',
    'functions-account-admin/new-staff-disabled-origin-finalization-firestore-store.js':'3c989b1569bed52717774754fde9aea107d5090a257ffde07800d3c6eebd313a',
    'tools/package9-factor-emulator-deps/package.json':'f9884f296d7f7d702155fb9026eb5c7925f29b42e1c9216a35703d885bb092fc',
    'tools/package9-factor-emulator-deps/pnpm-lock.yaml':'483547d6b37b5c6735fb71ca2a2762ebd4208de88a914d498db13eefd7cd4bf8',
    'tools/package9-factor-firestore-preflight.cjs':'840f87215d42dda43617a68d3264b659633c1e6c53c3bf69b159f61f1f1ce61b'};
  for(const [name,hash] of Object.entries(pinned)){
    assert.equal(sha(name),hash,name);assert.ok(runner.includes(name)&&runner.includes(hash),name);
  }
  for(const value of ['demo-pal-package9-disabled-origin-finalization','127.0.0.1:8096',
    '4416','9150','8285',"'--only','firestore'",'Require-QInheritedEnvironment',
    'Initialize-SecureWorkspace','Remove-ExactArtifacts','Stop-ExactTree','Wait-CopyTasks',
    '201096952','192441a9d27da813bada974bb88b4cf64d37a9589ed37f204374d411ca5ce07f'])
    assert.ok(runner.includes(value),value);
  assert.match(runner,/^param\(\[switch\]\$SelfTest, \[switch\]\$AclFailureSelfTest, \[switch\]\$StartupSelfTest\)/);
  assert.match(runner,/\$Finalization = \$true/);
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
    'PACKAGE9_DISABLED_ORIGIN_FINALIZATION_STARTUP_SELFTEST_PASS');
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
    assert.match(result.stdout,/PACKAGE9_DISABLED_ORIGIN_FINALIZATION_EMULATOR_FAIL/);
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
  assert.equal(result.stdout.trim(),'PACKAGE9_DISABLED_ORIGIN_FINALIZATION_RUNNER_SELFTEST_PASS');
  assert.equal(fs.existsSync(selfRoot),false);
  const acl=invoke(['-AclFailureSelfTest']);assert.equal(acl.status,0,acl.stderr);
  assert.equal(acl.stdout.trim(),'PACKAGE9_DISABLED_ORIGIN_FINALIZATION_ACL_FAILURE_SELFTEST_PASS');
  assert.equal(fs.existsSync(aclRoot),false);
});
