import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const read=name=>fs.readFileSync(new URL(`../${name}`,import.meta.url));
const sha=name=>crypto.createHash('sha256').update(read(name)).digest('hex');
const runnerName='tools/package9-creation-fence-emulator-run.ps1';
const runnerPath=fileURLToPath(new URL(`../${runnerName}`,import.meta.url));
const mainRoot='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-creation-fence-r01';
const selfRoot='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-creation-fence-runner-selftest-r01';
const aclRoot='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-creation-fence-runner-acl-failure-r01';
const cleanEnv=()=>({...process.env,GCLOUD_PROJECT:'',GOOGLE_CLOUD_PROJECT:'',
  FIREBASE_PROJECT_ID:'',FIREBASE_CONFIG:'',FIRESTORE_EMULATOR_HOST:''});
const invoke=(args,env=cleanEnv())=>spawnSync('powershell.exe',
  ['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',runnerPath,...args],
  {encoding:'utf8',timeout:15_000,windowsHide:true,env});

test('fixed local profile pins all executable and safety inputs',()=>{
  const runner=read(runnerName).toString();
  assert.ok(runner.includes(sha('tests/package9-creation-fence-runner-boundary.test.mjs')));
  const pinned={
    'firebase.package9.creation-fence-emulator.json':'c639716afaa2c8974bb823877c829277434e8441b41fbb8b732130a45367d9cd',
    'firestore.package9.factor-demo.rules':'7bff2de50c73415a3b12a6783f42ff621b1b04803ffc4e2634e6ba68e5d655f9',
    'tests/security-emulator/package9-creation-fence.emulator.test.mjs':'487283c2572829380eb5546d98af5fec378ffd0f37cb246cdfa86322348e560c',
    'tests/security-emulator/package9-new-staff-mfa-preparation-guards.mjs':'ddf742a300929299027166f2be7a0bfaeb84021ed40321ddfd99c07a8a01bb4d',
    'tests/security-emulator/package9-recovery-delivery-fixture-safety.mjs':'33e7d07bcc07763b98c1800a766edcc54ce9c0d2ee69bd95c1459900d5f195e7',
    'tests/package9-creation-fence-emulator-preparation-boundary.test.mjs':'c2c97f28f4f4514a2599ade16cc0f0fd60818d187419d942bec19b4245660968',
    'tests/package9-creation-fence-classifier.test.cjs':'998e11b2ffae7f6dfbeaad0436a0401536ebfc57d716bfefd720d1ca7e7d33a4',
    'tools/package9-creation-fence-phase-classifier.js':'6da042bd1d2d8c2601c429cc4c991afe561330ccc5849723deafbfa75580cf9b',
    'functions-account-admin/new-staff-creation-fence-transaction-adapter.js':'0fcd76c85e99177ee5c27caf83647e5059ed8099bd261edaefb62aabc1802264',
    'functions-account-admin/new-staff-creation-fence-firestore-store.js':'506b5bb57483bd2dc7ed82da09f8de3dacaead23fe93e7f64e800bd612c5ed69',
    'functions-account-admin/new-staff-provenance-policy.js':'291ebde03edb6c2891a948a1f01c0e8a10b6be0eb7f1ec859a20ba8e9ba53a8e',
    'tools/package9-factor-emulator-deps/package.json':'f9884f296d7f7d702155fb9026eb5c7925f29b42e1c9216a35703d885bb092fc',
    'tools/package9-factor-emulator-deps/pnpm-lock.yaml':'483547d6b37b5c6735fb71ca2a2762ebd4208de88a914d498db13eefd7cd4bf8',
    'tools/package9-factor-firestore-preflight.cjs':'840f87215d42dda43617a68d3264b659633c1e6c53c3bf69b159f61f1f1ce61b'
  };
  for(const [name,hash] of Object.entries(pinned)){
    assert.equal(sha(name),hash,name);
    assert.ok(runner.includes(name)&&runner.includes(hash),name);
  }
  for(const value of ['demo-pal-package9-creation-fence','127.0.0.1:8094','4414','9150','8285',
    "'--only','firestore'",'Require-QInheritedEnvironment','Initialize-SecureWorkspace',
    'Remove-ExactArtifacts','Stop-ExactTree','Wait-CopyTasks','201096952',
    '192441a9d27da813bada974bb88b4cf64d37a9589ed37f204374d411ca5ce07f'])
    assert.ok(runner.includes(value),value);
  assert.match(runner,/^param\(\[switch\]\$SelfTest, \[switch\]\$AclFailureSelfTest\)/);
  assert.match(runner,/\$CreationFence = \$true/);
  assert.doesNotMatch(runner.split('\n')[0],/\[string\]\$Project|\[string\]\$Config|\[string\]\$Command/i);
  const config=JSON.parse(read('firebase.package9.creation-fence-emulator.json'));
  assert.deepEqual(config.emulators.firestore,{host:'127.0.0.1',port:8094});
  assert.deepEqual(config.emulators.hub,{host:'127.0.0.1',port:4414});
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
    assert.match(result.stdout,/PACKAGE9_CREATION_FENCE_EMULATOR_FAIL/);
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
    assert.match(result.stdout,/PACKAGE9_CREATION_FENCE_EMULATOR_FAIL/);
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
  assert.equal(result.stdout.trim(),'PACKAGE9_CREATION_FENCE_RUNNER_SELFTEST_PASS');
  assert.equal(fs.existsSync(selfRoot),false);
  const acl=invoke(['-AclFailureSelfTest']);
  assert.equal(acl.status,0,acl.stderr);
  assert.equal(acl.stdout.trim(),'PACKAGE9_CREATION_FENCE_ACL_FAILURE_SELFTEST_PASS');
  assert.equal(fs.existsSync(aclRoot),false);
});
