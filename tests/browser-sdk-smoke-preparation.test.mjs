import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {composeBrowserSdkPort,guardedBrowserSdkImport} from '../tools/package8-browser-sdk-smoke.mjs';
const scope={GCLOUD_PROJECT:'demo-pal-linked-field-browser-ownership',FIRESTORE_EMULATOR_HOST:'127.0.0.1:8096'};
const names=['initializeTestEnvironment','assertFails','assertSucceeds','doc','getDoc','setDoc','updateDoc','deleteDoc','collection','getDocs','runTransaction','deleteField'];
const modules=()=>[Object.fromEntries(names.slice(0,3).map(n=>[n,()=>{throw Error('must never be called');}])),
  Object.fromEntries(names.slice(3).map(n=>[n,()=>{throw Error('must never be called');}]))];
test('scope and credential denials precede verification and all external imports',async()=>{
  for(const env of [{},{...scope,GCLOUD_PROJECT:'pal-safety-hub-staging'},{...scope,NODE_OPTIONS:'sensitive'},
    {...scope,GOOGLE_APPLICATION_CREDENTIALS:'sensitive'}]){
    let calls=0;await assert.rejects(guardedBrowserSdkImport({env,verify:()=>{calls++;},importer:()=>{calls++;}}));assert.equal(calls,0);
  }
});
test('actual loader orchestration verifies before and after two exact imports and never calls SDK functions',async()=>{
  const pair=modules(),calls=[];
  const port=await guardedBrowserSdkImport({env:scope,verify:()=>{calls.push('verify');return ['rules-url','client-url'];},
    importer:async url=>{calls.push(url);return pair[url==='rules-url'?0:1];}});
  assert.deepEqual(calls,['verify','rules-url','client-url','verify']);assert.deepEqual(Object.keys(port),names);assert.ok(Object.isFrozen(port));
  const captured=port.doc;pair[1].doc=()=>{};assert.equal(port.doc,captured);
});
test('missing/getter/trapped methods, import failure and post-import source drift fail with fixed errors',async()=>{
  for(const mode of ['missing','getter','proxy','import','drift']){
    const pair=modules();let verifies=0,getters=0;
    if(mode==='missing')delete pair[1].doc;
    if(mode==='getter')Object.defineProperty(pair[1],'doc',{get(){getters++;throw Error('private');}});
    if(mode==='proxy')pair[1]=new Proxy(pair[1],{getOwnPropertyDescriptor(){throw Error('private');}});
    await assert.rejects(guardedBrowserSdkImport({env:scope,verify:()=>{if(++verifies===2&&mode==='drift')throw Error('private');return ['a','b'];},
      importer:async url=>{if(mode==='import')throw Error('private');return pair[url==='a'?0:1];}}),/^Error: P8_BROWSER_SDK_SMOKE_DENIED$/);
    assert.equal(getters,0);
  }
  assert.throws(()=>composeBrowserSdkPort(null,null),/DENIED/);
});
test('native source stays tied to audited retained graph and exact ESM exports; no SDK initialization or emulator invocation',()=>{
  const source=fs.readFileSync(new URL('../tools/package8-browser-sdk-smoke.mjs',import.meta.url),'utf8');
  for(const text of ['eb607cc791c4e14b4d3897116ac7264c949d874669a8ab4f04ddc5c7da0b3df7',
    'stages/audit/cli.stdout','resolved-lock-receipt.json','--approved-sdk-import-only','meta.exports?.[key]?.node?.import'])assert.ok(source.includes(text));
  assert.doesNotMatch(source,/initializeTestEnvironment\(|initializeApp\(|connectFirestoreEmulator\(|spawn\(|exec\(|fetch\(|https?:\/\//);
});
test('bounded import runner pins all executable inputs, clears inherited environment and preserves one-use evidence',()=>{
  const source=fs.readFileSync(new URL('../tools/package8-browser-sdk-smoke-run.ps1',import.meta.url),'utf8');
  for(const file of ['tools/package8-browser-sdk-smoke.mjs','tools/package8-field-read-transaction-run.ps1',
    'tools/package8-current-source-registry-validation.ps1','tools/package8-sdk14-transaction-run.ps1',
    'tests/security-emulator/package8-linked-field-browser-matrix.mjs','tests/rules-affected-keys-fixture-ownership.mjs']){
    const body=fs.readFileSync(new URL('../'+file,import.meta.url));
    assert.ok(source.includes(createHash('sha256').update(body).digest('hex')),file+' SHA');
    assert.ok(source.includes(String(body.length)),file+' size');
  }
  assert.match(source,/if\(-not \$ApprovedBrowserSdkImport -or \$Executor -cne 'CONTROL_ROOM'\)/);
  assert.match(source,/'node' 30000 65536 \$environment/);
  assert.match(source,/Require-Absent \$root/);assert.match(source,/FileMode\]::CreateNew/);assert.match(source,/FileShare\]::None/);
  assert.match(source,/finally\{if\(\$null -ne \$lock\)\{\$lock.Dispose\(\)\}\}/);
  assert.doesNotMatch(source,/Remove-Item|Copy-Item|pnpm\.mjs|firebase\.exe|java\.exe|GetEnvironmentVariables|GOOGLE_APPLICATION_CREDENTIALS|https?:\/\//);
});
