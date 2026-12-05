import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const file=new URL('../tools/package8-field-read-sdk-restore.ps1',import.meta.url);
const source=fs.readFileSync(file,'utf8');
const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
function invoke(args){return spawnSync(pwsh,['-NoProfile','-File',fileURLToPath(file),...args],{encoding:'utf8',timeout:15000,windowsHide:true});}
test('restore missing/ambiguous approval stops without mutation',()=>{
  for(const args of [[],['-ApprovedOfflineRestore'],['-ApprovedPolicyCacheRestore'],['-ApprovedOfflineRestore','-ApprovedPolicyCacheRestore','-Executor','CONTROL_ROOM'],['-ApprovedOfflineRestore','-PreparationSelfTest','-Executor','CONTROL_ROOM']]){
    const child=invoke(args);assert.equal(child.status,1);assert.equal(child.stderr,'');
    assert.equal(child.stdout.trim(),'P8_FIELD_SDK_STOP|SPECIFIC_APPROVAL_REQUIRED');
  }
});
test('restore stays blocked for offline fetch review even with its old execution switch',()=>{
  const child=invoke(['-ApprovedOfflineRestore','-Executor','CONTROL_ROOM']);
  assert.equal(child.status,1);assert.equal(child.stderr,'');
  assert.equal(child.stdout.trim(),'P8_FIELD_SDK_STOP|OFFLINE_FETCH_REVIEW_REQUIRED');
  assert.ok(source.indexOf('OFFLINE_FETCH_REVIEW_REQUIRED')<source.indexOf("$stage='HELPERS'"));
});
test('consumed r05 switch stops before helpers without another restore attempt',()=>{
  const child=invoke(['-ApprovedPolicyCacheRestore','-Executor','CONTROL_ROOM']);
  assert.equal(child.status,1);assert.equal(child.stderr,'');
  assert.equal(child.stdout.trim(),'P8_FIELD_SDK_STOP|R05_APPROVAL_CONSUMED');
  assert.ok(source.indexOf('R05_APPROVAL_CONSUMED')<source.indexOf("$stage='HELPERS'"));
});
test('restore actual named helper imports and exact local source/tool pins pass without installing',()=>{
  const paths=['C:/Users/JVPAN/AppData/Local/Temp/pal-p8-field-read-sdk14-r05','C:/Users/JVPAN/AppData/Local/Temp/pal-p8-field-read-sdk14-r04','C:/Users/JVPAN/AppData/Local/Temp/pal-rules-affected-keys-r01.lock',
    'C:/Users/JVPAN/AppData/Local/Temp/pal-p8-field-read-sdk14-r03',
    'C:/Users/JVPAN/AppData/Local/Temp/pal-p8-field-read-sdk14-r02',
    'C:/Users/JVPAN/AppData/Local/Temp/pal-p8-field-read-sdk14-r01'];
  const before=paths.map(path=>fs.existsSync(path));
  const child=invoke(['-PreparationSelfTest','-Executor','CONTROL_ROOM']);
  assert.equal(child.status,0,child.stdout);assert.equal(child.stderr,'');
  assert.equal(child.stdout.trim(),'P8_FIELD_SDK_RESTORE_PREPARATION_PASS');
  assert.deepEqual(paths.map(path=>fs.existsSync(path)),before);
});
test('actual NODE_OPTIONS preload denies network/DNS/child entry points without contacting services',()=>{
  const guard=fileURLToPath(new URL('./package8-field-read-sdk-network-guard.cjs',import.meta.url));
  const code=`const assert=require('node:assert/strict');
    for(const action of [()=>require('node:net').connect(1,'127.0.0.1'),()=>new (require('node:net').Socket)().connect(1,'127.0.0.1'),
      ()=>require('node:https').get('https://example.invalid'),()=>require('node:http2').connect('https://example.invalid'),
      ()=>require('node:dns').lookup('example.invalid'),()=>require('node:dns').promises.lookup('example.invalid'),
      ()=>require('node:child_process').spawnSync('unused'),()=>fetch('https://example.invalid')])
      assert.throws(action,/P8_FIELD_SDK_NETWORK_OR_CHILD_DENIED/);
    (async()=>{
      for(const [name,key,args] of [['node:net','connect',[1,'127.0.0.1']],['node:https','get',['https://example.invalid']],
        ['node:child_process','spawn',['unused']]]) {
        const api=await import(name);assert.throws(()=>api[key](...args),/P8_FIELD_SDK_NETWORK_OR_CHILD_DENIED/);
      }
      process.stdout.write('P8_FIELD_SDK_NETWORK_GUARD_PASS\\n');
    })().catch(()=>{process.exitCode=1});`;
  const env={...process.env,NODE_OPTIONS:'--require "'+guard.replaceAll('\\','/')+'"'};
  const child=spawnSync(process.execPath,['-e',code],{env,encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(child.status,0,child.stderr);assert.equal(child.stdout.trim(),'P8_FIELD_SDK_NETWORK_GUARD_PASS');
  assert.deepEqual(child.stderr.trim().split(/\r?\n/),Array(11).fill('P8_FIELD_SDK_GUARD_DENIED'));
});
test('one install uses frozen offline copied store, disables scripts/network/retries and never deletes evidence',()=>{
  assert.equal((source.match(/'install','--offline','--frozen-lockfile','--ignore-scripts'/g)||[]).length,1);
  assert.match(source,/'--verify-store-integrity','--fetch-retries=0'/);
  assert.match(source,/'npm_config_registry'='https:\/\/registry.invalid\/'/);
  assert.match(source,/'NODE_OPTIONS'=/);assert.match(source,/180000 2097152 \$environment/);
  assert.match(source,/pal-p8-field-read-sdk14-r05/);assert.match(source,/Require-Absent \$root/);
  assert.match(source,/'--pm-on-fail=error'/);assert.doesNotMatch(source,/manage-package-manager-versions|--pm-on-fail=(?:warn|ignore|download)/);
  assert.doesNotMatch(source,/Invoke-WebRequest|Invoke-RestMethod|gcloud|emulators:|firebase deploy|Remove-Item|\.delete\(/);
  assert.ok(source.indexOf('if($PreparationSelfTest)')<source.indexOf("$stage='LOCK'"));
});
test('fresh r05 bounds preparation at180s and reuses only historically pinned genuine policy-cache bytes',()=>{
  assert.match(source,/--prepare-exact-secured-root'\) \$root 'offline' 180000 2048 \$environment/);
  assert.doesNotMatch(source,/pal-p8-field-read-sdk14-r01|pal-p8-field-read-sdk14-r02|pal-p8-field-read-sdk14-r03|pal-p8-field-read-sdk14-r04|--resume|--force/);
  const prepare=fs.readFileSync(new URL('../tools/package8-field-read-sdk-prepare.py',import.meta.url),'utf8');
  const smoke=fs.readFileSync(new URL('./package8-field-read-sdk-smoke.cjs',import.meta.url),'utf8');
  assert.match(prepare,/pal-p8-field-read-sdk14-r05/);assert.match(smoke,/pal-p8-field-read-sdk14-r05/);
  assert.match(source,/Require-OwnedFile .*lockfile-verified\.jsonl' 1150 '6a01fa95/);
  assert.match(prepare,/policy history pin/);assert.match(prepare,/original policy cache changed/);
  assert.doesNotMatch(source,/trustLockfile|trust-lockfile|minimum-release-age/);
  assert.match(prepare,/entries > 20000/);assert.match(prepare,/size > 268435456/);
  assert.match(prepare,/original cache changed/);assert.match(prepare,/path\.open\('xb'\)/);
  assert.match(source,/--frozen-lockfile','--ignore-scripts'/);assert.match(source,/--verify-store-integrity/);
});
test('NODE_OPTIONS normalization preserves spaces and eliminates Windows backslash parsing in actual child environment',()=>{
  assert.match(source,/Get-SdkRestoreNodeOptions \$guard/);
  assert.match(source,/\$guardPath\.Replace\('\\','\/'\)/);
  assert.match(source,/C:\/controlled space\/guard\.cjs/);
  // The real guard path is fixed; wrong old quoting is reproduced only in a
  // child that fails preload before any entry code or service access.
  const guard=fileURLToPath(new URL('./package8-field-read-sdk-network-guard.cjs',import.meta.url));
  const child=spawnSync(process.execPath,['-e','process.stdout.write("ENTRY_REACHED")'],
    {env:{...process.env,NODE_OPTIONS:'--require "'+guard+'"'},encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(child.status,1);assert.equal(child.stdout,'');assert.match(child.stderr,/MODULE_NOT_FOUND/);
  assert.ok(child.stderr.includes(guard.replaceAll('\\','')));
});
