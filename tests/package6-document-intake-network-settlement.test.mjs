// Existing generated bootstrap model plus injected settlement callback; no SDK.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const file=new URL('./package6-document-intake-runtime-server-bootstrap.test.mjs',import.meta.url);
const text=fs.readFileSync(file,'utf8'),cut=text.lastIndexOf('const {prepare}=await import(');assert.ok(cut>0);
let prefix=text.slice(0,cut).replace(/(?<!['"])import\.meta\.url/g,JSON.stringify(file.href));
prefix=prefix.replace(/from '\.\.\/tools\/([^']+)'/g,(_,name)=>'from '+JSON.stringify(new URL('../tools/'+name,import.meta.url).href));
// Alter only the fixture assembly, passing an optional model hook through setup.
prefix=prefix.replace('const tail=`','let tail=`');
const addition=`
tail=tail.replace('const {setup:prepare}=await import(url(composite));export {prepare};',
  "composite=once(composite,'async function setup({','async function setup({networkSettlement,');"+
  "composite=once(composite,'now:Date.now,assertScope:()=>allowed});','now:Date.now,assertScope:()=>allowed,...(networkSettlement===undefined?{}:{settleNetwork:typeof networkSettlement===\\\"function\\\"?()=>networkSettlement({bootstrap,network}):networkSettlement})});');"+
  'const {setup:prepare}=await import(url(composite));export {prepare};');
const {prepare}=await import('data:text/javascript;base64,'+Buffer.from(prefix+tail).toString('base64'));export {prepare};`;
const {prepare}=await import('data:text/javascript;base64,'+Buffer.from(prefix+addition).toString('base64'));
test('settlement runs after native termination and before complete network restoration',async()=>{
  let called=0,release;const gate=new Promise(resolve=>{release=resolve;});
  const s=await prepare({networkSettlement:async({bootstrap})=>{
    called++;const d=bootstrap.diagnostic();assert.equal(d.native.closed,true);assert.equal(d.native.terminated,true);
    assert.equal(d.network.restorationAttempted,false);await gate;
  }});
  await s.run();await s.server.validate();let done=false;const pending=s.server.close().then(()=>{done=true;});
  await new Promise(resolve=>setImmediate(resolve));assert.equal(called,1);assert.equal(done,false);
  assert.equal(s.bootstrap.diagnostic().network.restorationAttempted,false);release();await pending;
  assert.equal(s.bootstrap.diagnostic().network.restored,true);await s.server.close();assert.equal(called,1);
});
test('unproven native closure never calls settlement or restores containment',async()=>{
  let called=0;const s=await prepare({terminateError:true,networkSettlement:async()=>{called++;}});
  await s.run();await s.server.validate();await assert.rejects(s.server.close());assert.equal(called,0);
  assert.equal(s.bootstrap.diagnostic().network.restorationAttempted,false);
});
test('settlement rejection fails closed without complete assertion/restoration',async()=>{
  const s=await prepare({networkSettlement:async()=>{throw Error('MODEL_SETTLEMENT');}});
  await s.run();await s.server.validate();await assert.rejects(s.server.close());
  const d=s.bootstrap.diagnostic();assert.equal(d.phase,'UNCERTAIN');assert.equal(d.unsafe,true);
  assert.ok(d.closure.includes('NETWORK_SETTLEMENT'));assert.equal(d.network.restorationAttempted,false);
});
test('provided nonfunction settlement ports reject before startup',async()=>{
  for(const networkSettlement of [null,false,{}])await assert.rejects(prepare({networkSettlement}));
});
