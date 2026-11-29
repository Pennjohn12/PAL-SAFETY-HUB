// Complete server assembly with existing generated runtime and injected native
// constructor/loader/provider/listener/client ports. No real SDK or IO.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const file=new URL('./package6-document-intake-runtime-native-client.test.mjs',import.meta.url),text=fs.readFileSync(file,'utf8');
assert.equal(createHash('sha256').update(text).digest('hex'),'8a6e8aaeea0486b87b1bb5d164385b8e40a5084b9455bbf84b35b794618353ad');
const cut=text.indexOf('\nconst {createDocumentHookHostFixture:fixture}=await import(');assert.ok(cut>0);
let prefix=text.slice(0,cut).replace(/(?<!['"])import\.meta\.url/g,JSON.stringify(file.href));
prefix=prefix.replace(/from '\.\.\/tools\/([^']+)'/g,(_,name)=>`from '${new URL('../tools/'+name,import.meta.url).href}'`);
const url=s=>'data:text/javascript;base64,'+Buffer.from(s).toString('base64');
const prepared=await import(url(prefix+'\nexport {source};'));
const once=(s,a,b)=>{assert.equal(s.split(a).length,2,a.slice(0,70));return s.replace(a,()=>b);};
let source=prepared.source;
source=once(source,'loaderCloseError=false','loaderCloseError=false,deferPrepare=false,makeProviders=null,terminateGate=async()=>{}');
source=once(source,"events.push('model-client-terminate');if(terminateError)","events.push('model-client-terminate');await terminateGate();if(terminateError)");
source=once(source,'providers:(()=>{const http=', 'providers:makeProviders?makeProviders(f.options.HttpsError):(()=>{const http=');
source=once(source,'await controller.prepare();','if(!deferPrepare)await controller.prepare();');

const httpFile=new URL('./package6-document-intake-runtime-http.test.mjs',import.meta.url),body=fs.readFileSync(httpFile,'utf8');
assert.equal(createHash('sha256').update(body).digest('hex'),'58ad7c5a21b2889649591ec6525e2bc3bb7cdffbb2e9df4765d0288a66fdfdf2');
const begin=body.indexOf('\nconst parent='),setup=body.indexOf('\nasync function setup('),end=body.indexOf('\ntest(');assert.ok(begin>0&&setup>begin&&end>setup);
let composite=body.slice(0,begin)+`\nconst {createDocumentHookHostFixture:fixture}=await import(${JSON.stringify(url(source))});`+body.slice(setup,end)+'\nexport {setup};';
composite=once(composite,'loseAfterUpdate=false,invalidFinalClock=false','loseAfterUpdate=false,invalidFinalClock=false,terminateGate=async()=>{},terminateError=false');
composite=once(composite,'const x=await fixture();',`const x=await fixture({deferPrepare:true,terminateGate,terminateError,
  makeProviders(HttpsError){let http;return{prepare:()=>http=Object.freeze({HttpsError,onCall,express}),ports:()=>http,assertCurrent:()=>true};}});`);
composite=once(composite,'import {createDocumentIntakeRuntimeHttp}', 'import {createDocumentIntakeServerSession as createDocumentIntakeRuntimeHttp}');
composite=once(composite,'package6-document-intake-runtime-http.mjs','package6-document-intake-runtime-server-session.mjs');
composite=once(composite,'startedAtMs,runtime:x.controller,','startedAtMs,nativeRuntime:x.controller,');
composite=composite.replace(/from '\.\.\/tools\/([^']+)'/g,(_,name)=>`from '${new URL('../tools/'+name,import.meta.url).href}'`);
const {setup:prepare}=await import(url(composite));

test('one outer server session prepares exact native-shaped bindings and complete eight-case runtime before client/HTTP/database/loader closure',async()=>{
  const s=await prepare();assert.equal((await s.run()).matched,8);
  const result=await s.server.validate();assert.equal(result.database.observedReadStreams,18);assert.equal(result.database.observedCallOptions,22);
  await s.server.close();assert.equal(s.x.descriptorCloses(),1);assert.deepEqual(s.x.nativeCounts(),{constructions:1,terminations:1});
  assert.equal(s.server.diagnostic().phase,'CLOSED');assert.equal(s.server.diagnostic().nativeQualified,false);
});
test('HTTP and server closure wait for the owned asynchronous database termination before completing',async()=>{
  let release,began;const started=new Promise(resolve=>{began=resolve;}),gate=new Promise(resolve=>{release=resolve;});
  const s=await prepare({terminateGate:async()=>{began();await gate;}});await s.run();await s.server.validate();
  let done=false;const closing=s.server.close().then(()=>{done=true;});await started;await Promise.resolve();
  assert.equal(done,false);assert.equal(s.server.diagnostic().phase,'CLOSING');assert.equal(s.x.events.includes('model-loader-close'),false);
  release();await closing;assert.equal(done,true);assert.equal(s.x.controller.diagnostic().terminated,true);
});
test('native-shaped asynchronous termination failure cannot become successful HTTP or server closure',async()=>{
  const s=await prepare({terminateError:true});await s.run();await s.server.validate();await assert.rejects(s.server.close());
  assert.equal(s.server.diagnostic().phase,'UNCERTAIN');assert.equal(s.server.diagnostic().http.unsafe,true);
  assert.equal(s.x.controller.diagnostic().terminated,false);assert.equal(s.x.events.includes('model-loader-close'),true);
});
