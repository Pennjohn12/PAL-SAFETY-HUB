// Injected guarded Module/loader/export records only. No native graph loads.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createDocumentIntakeHttpProviderBinding,INTAKE_HTTP_PROVIDER_PINS} from '../tools/package6-document-intake-runtime-http-providers.mjs';
const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/';
function setup(change=()=>{}){
  const loads=[];let getterCalls=0;
  class HttpsError extends Error{};const onCall=()=>{};
  const express=Object.assign(()=>{},{raw:()=>{},application:{},request:{},response:{}});
  const exports=[{HttpsError,onCall},{HttpsError},express,express];
  Object.defineProperty(exports[0],'https_exports',{enumerable:true,get(){getterCalls++;throw Error('UNRELATED_GETTER');}});
  const moduleApi={};Object.defineProperty(moduleApi,'_load',{writable:false,configurable:true,value(name,parent,main){
    assert.equal(this,moduleApi);assert.equal(parent,null);assert.equal(main,false);loads.push(name);
    return exports[INTAKE_HTTP_PROVIDER_PINS.findIndex(([p])=>root+p===name)];}});
  const loader={assertCurrent:()=>true,diagnostic:()=>({phase:'COLLECTED',unsafe:false,pending:0})};
  const serverEntries=INTAKE_HTTP_PROVIDER_PINS.map(([p,bytes,sha256])=>({path:root+p,bytes,sha256}));
  serverEntries.push({path:root+'functions-package.json'},{path:root+'express-package.json'});
  change({exports,moduleApi,loader,serverEntries,express,HttpsError});
  const binding=createDocumentIntakeHttpProviderBinding({moduleApi,loader,serverEntries});
  return{binding,exports,loads,moduleApi,loader,express,HttpsError,getterCalls:()=>getterCalls};
}
test('four exact exports use installed guarded loader and shared error/Express identities without invoking lazy exports',()=>{
  const x=setup();assert.equal(x.loads.length,0);const p=x.binding.prepare();
  assert.equal(p.HttpsError,x.HttpsError);assert.equal(p.express,x.express);assert.equal(x.binding.ports(),p);
  assert.deepEqual(x.loads,INTAKE_HTTP_PROVIDER_PINS.map(([p])=>root+p));assert.equal(x.getterCalls(),0);
  assert.equal(x.binding.assertCurrent(),true);assert.equal(x.binding.diagnostic().nativeQualified,false);
});
test('mixed errors, substituted Express and non-data selected exports reject before returning native ports',()=>{
  for(const change of [s=>{s.exports[1].HttpsError=class Foreign extends Error{};},s=>{s.exports[3]=()=>{};},
    s=>{Object.defineProperty(s.exports[0],'onCall',{get(){throw Error('SELECTED_GETTER');}});}]){
    const x=setup(change);assert.throws(()=>x.binding.prepare());assert.equal(x.binding.diagnostic().unsafe,true);assert.throws(()=>x.binding.ports());
  }
});
test('changed provider prototypes or loader cannot regain authority by restoring a field after denial',()=>{
  const x=setup();x.binding.prepare();x.express.response.leaked=true;
  assert.throws(()=>x.binding.assertCurrent());delete x.express.response.leaked;assert.throws(()=>x.binding.assertCurrent());
  const y=setup();y.binding.prepare();Object.defineProperty(y.moduleApi,'_load',{value:()=>{},writable:false});assert.throws(()=>y.binding.assertCurrent());
});
test('unqualified load descriptor and mismatched source pin cannot start provider loading',()=>{
  assert.throws(()=>setup(s=>{s.serverEntries[0].sha256='0'.repeat(64);}));
  const x=setup(s=>{Object.defineProperty(s.moduleApi,'_load',{writable:true});});assert.throws(()=>x.binding.prepare());assert.equal(x.loads.length,0);
});
