// Read-only source transforms and injected model ports. No native SDK or runtime.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const url=s=>'data:text/javascript;base64,'+Buffer.from(s).toString('base64');
const tool=n=>new URL('../tools/'+n,import.meta.url);
const once=(s,a,b)=>{assert.equal(s.split(a).length,2,a);return s.replace(a,()=>b);};
const absolute=s=>s.replace(/from '\.\/([^']+)'/g,(_,n)=>'from '+JSON.stringify(tool(n).href));

// Evaluate the proposed provider patch without changing any pinned input.
const providerPatched=fs.readFileSync(tool('package6-document-intake-runtime-http-providers.mjs'),'utf8');
const providerText=once(providerPatched,'rows.map(name=>{const value=','rows.map(name=>{state();const value=');
const providerBefore=await import(url(providerText));
const providerAfter=await import(url(providerPatched));
function providerFixture(module,{tamperAt=0,initialBad=false}={}){
  let checks=0,loads=0,bad=initialBad;
  class HttpsError extends Error{}
  const express=Object.assign(()=>{},{raw(){},application:{},request:{},response:{}});
  const values=[{HttpsError,onCall(){}},{HttpsError},express,express];
  const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/';
  const serverEntries=module.INTAKE_HTTP_PROVIDER_PINS.map(([p,bytes,sha256])=>({path:root+p,bytes,sha256}));
  serverEntries.push({path:root+'extra1'},{path:root+'extra2'});
  const loader={assertCurrent(){checks++;if(bad)throw Error('MODEL_SOURCE_DRIFT');return true;},diagnostic:()=>({phase:'COLLECTED',unsafe:false,pending:0})};
  const moduleApi={};Object.defineProperty(moduleApi,'_load',{writable:false,configurable:true,value(name){
    const index=serverEntries.findIndex(row=>row.path===name);loads++;if(loads===tamperAt)bad=true;return values[index];
  }});
  return {binding:module.createDocumentIntakeHttpProviderBinding({moduleApi,loader,serverEntries}),counts:()=>({checks,loads}),restore:()=>{bad=false;}};
}
test('provider proposed patch removes exactly four repeated pre-load checks',()=>{
  for(const [module,count]of [[providerBefore,10],[providerAfter,6]]){
    const x=providerFixture(module);x.binding.prepare();assert.deepEqual(x.counts(),{checks:count,loads:4});
    x.binding.assertCurrent();assert.equal(x.counts().checks,count+1);
  }
});
test('provider retains initial and every native-load postflight with sticky denial',()=>{
  for(const options of [{initialBad:true},...[1,2,3,4].map(tamperAt=>({tamperAt}))]){
    const x=providerFixture(providerAfter,options);assert.throws(()=>x.binding.prepare());
    assert.equal(x.counts().loads,options.tamperAt??0);assert.equal(x.binding.diagnostic().unsafe,true);
    x.restore();assert.throws(()=>x.binding.ports());
  }
});

// Reuse the established fully generated model fixture, not native execution.
const fixtureFile=new URL('./package6-document-intake-runtime-native-client.test.mjs',import.meta.url);
const fixtureText=fs.readFileSync(fixtureFile,'utf8');
const cutoff=fixtureText.lastIndexOf('const {createDocumentHookHostFixture:fixture}=');assert.ok(cutoff>0);
let prefix=fixtureText.slice(0,cutoff).replace(/(?<!['"])import\.meta\.url/g,JSON.stringify(fixtureFile.href));
prefix=prefix.replace(/from '\.\.\/tools\/([^']+)'/g,(_,n)=>'from '+JSON.stringify(tool(n).href));
const {source:baseFixture}=await import(url(prefix+'\nexport {source};'));
const owned=fs.readFileSync(tool('package6-document-intake-runtime-owned.mjs'),'utf8');
const ownedBefore=once(owned,"if(unsafe)fail('VALIDATE');const result=await runtime.validate();","if(unsafe)fail('VALIDATE');transport.assertCurrent();const result=await runtime.validate();");
const ownedUrl=url(absolute(owned));
const ownedBeforeUrl=url(absolute(ownedBefore));
let native=fs.readFileSync(tool('package6-document-intake-runtime-native-client.mjs'),'utf8');
const nativeBefore=once(native,"async validate(){try{if(!runtime)","async validate(){try{scope();if(!runtime)");
const nativeBeforeUrl=url(once(absolute(nativeBefore),JSON.stringify(tool('package6-document-intake-runtime-owned.mjs').href),JSON.stringify(ownedBeforeUrl)));
native=once(absolute(native),JSON.stringify(tool('package6-document-intake-runtime-owned.mjs').href),JSON.stringify(ownedUrl));
const nativeUrl=url(native);
async function makeFixture(patched){
  let source='let sourceCheckCount=0;\n'+baseFixture;
  source=once(source,'ports:()=>http','ports:()=>{sourceCheckCount++;return http;}');
  source=once(source,'nativeCounts:()=>','sourceChecks:()=>sourceCheckCount,resetSourceChecks:()=>{sourceCheckCount=0;},nativeCounts:()=>');
  source=once(source,tool('package6-document-intake-runtime-native-client.mjs').href,patched?nativeUrl:nativeBeforeUrl);
  return (await import(url(source))).createDocumentHookHostFixture;
}
const before=await makeFixture(false),after=await makeFixture(true);
async function exercise(x){x.f.enable();for(const row of x.contract.cases){let result;try{result={data:await x.f.routes[row.route]({data:row.data})};}catch(error){result={code:'functions/'+error.code};}x.contract.assertOutcome(row.id,result);}}
test('validate removes exactly two synchronous checks and retains completion checks',async()=>{
  const counts=[];
  for(const fixture of [before,after]){
    const x=await fixture();await exercise(x);x.resetSourceChecks();
    const pending=x.controller.validate(),synchronous=x.sourceChecks();
    const result=await pending;assert.equal(result.observedReadStreams,18);
    counts.push({synchronous,total:x.sourceChecks()});await x.controller.close();
  }
  assert.equal(counts[0].synchronous-counts[1].synchronous,2);
  assert.equal(counts[0].total-counts[1].total,2);
  assert.ok(counts[1].synchronous>=1);assert.ok(counts[1].total>counts[1].synchronous);
});
test('validate rejects endpoint drift both before entry and across await, permanently',async()=>{
  for(const during of [false,true]){
    const x=await after();await exercise(x);let pending;
    if(during)pending=x.controller.validate();
    x.nativeEnv.FIRESTORE_EMULATOR_HOST='remote.invalid:8095';
    if(!during)pending=x.controller.validate();
    await assert.rejects(pending);x.nativeEnv.FIRESTORE_EMULATOR_HOST='127.0.0.1:8095';
    assert.throws(()=>x.controller.assertReady());try{await x.controller.close();}catch{}
  }
});
