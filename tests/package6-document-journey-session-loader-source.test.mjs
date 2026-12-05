// Reuse the existing covered-load/allocation fixture. SDK bodies are read as
// TEXT only; its original extension callback installs synthetic model exports.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {buildDocumentJourneySessionLoaderSource as build,DOCUMENT_SESSION_CLASS_SOURCES as classes} from '../tools/package6-document-journey-session-loader-source.mjs';
import {buildDocumentJourneySessionAttachmentSource as attachment} from '../tools/package6-document-journey-session-attachment-source.mjs';
const root=process.env.PAL_REPO_ROOT;assert.ok(root);
const hash=v=>createHash('sha256').update(v).digest('hex');
const url=p=>pathToFileURL(path.join(root,p)).href;
const data=s=>'data:text/javascript;base64,'+Buffer.from(s).toString('base64');
const built=build();
const generated=built.files[built.manifest.entry].replace(/from '\.\/([^']+)'/g,(_,name)=>"from '"+url('tools/'+name)+"'");
const moduleUrl=data(generated);
const text=fs.readFileSync(path.join(root,'tests/package6-document-flow-runtime-firestore-loader-source.test.mjs'),'utf8');
assert.equal(hash(text),'bcef2403996658b5df2d7a07940918966cd2a8c222dd3852ed07c33bfb797211');
const end=text.indexOf('// Reuse only the existing host model');assert.ok(end>0);
const once=(s,a,b)=>{assert.equal(s.split(a).length,2,a);return s.replace(a,()=>b);};
let prefix=text.slice(0,end).replace(/from '\.\.\/tools\/([^']+)'/g,(_,name)=>"from '"+url('tools/'+name)+"'");
prefix=once(prefix,"import {createDocumentFirestoreLoader,reviewDocumentFirestoreLoaderGuardSource} from '"+url('tools/package6-document-flow-runtime-firestore-loader-source.mjs')+"';",
 `import {createDocumentJourneySessionLoader as createDocumentFirestoreLoader,reviewDocumentFirestoreLoaderGuardSource} from '${moduleUrl}';`);
prefix=once(prefix,'function memoryLoader(moduleExports={},options={}){',`
const sessionClasses=${JSON.stringify(classes)};
const sessionAbsolute=name=>path.win32.join(retained.root,sessionClasses.find(row=>row[0]===name)[1]);
for(const [name,p,bytes,pin]of sessionClasses){
 const b=fs.readFileSync(path.win32.join(retained.root,p));assert.equal(b.length,bytes);assert.equal(hash(b),pin);
 raw.set(canon(sessionAbsolute(name)),b);
}
for(const p of ['.pnpm/fetch-blob@3.2.0/node_modules/fetch-blob/streams.cjs','.pnpm/node-domexception@1.0.0/node_modules/node-domexception/index.js']){
 const name=path.win32.join(retained.root,p);raw.set(canon(name),fs.readFileSync(name));
}
function memoryLoader(moduleExports={},options={}){`);
prefix=once(prefix,'const name=Object.keys(DOCUMENT_FIRESTORE_HOST_SOURCE_PINS).find(name=>canon(absolute(name))===canon(filename));',
 `const name=Object.keys(DOCUMENT_FIRESTORE_HOST_SOURCE_PINS).find(name=>canon(absolute(name))===canon(filename))
   ??sessionClasses.find(row=>canon(sessionAbsolute(row[0]))===canon(filename))?.[0];`);
prefix=once(prefix,'record.exports=Object.hasOwn(moduleExports,name)?moduleExports[name]:{name};',
 `record.exports=Object.hasOwn(moduleExports,name)?moduleExports[name]:sessionClasses.some(row=>row[0]===name)?{[name]:class MemoryClass{},name}:{name};`);
const {memoryLoader,absolute,sessionAbsolute,canon}=await import(data(prefix+'\nexport {memoryLoader,absolute,sessionAbsolute,canon};'));

test('current owner includes one extended original loader and its complete support closure; consumed source unchanged',()=>{
 const a=attachment();assert.equal(a.manifest.files.length,30);assert.equal(a.files[built.manifest.entry],built.files[built.manifest.entry]);
 assert.ok(a.files[a.manifest.factoryEntry].includes('createSessionLoader:createDocumentJourneySessionLoader'));
 assert.ok(!a.files[a.manifest.factoryEntry].includes('prepareSessionSource:'));
 for(const name of [...Object.keys(built.files),a.manifest.factoryEntry])for(const m of a.files[name].matchAll(/^import [^\n]+? from ['"]\.\/([^'"]+)['"]/gm))assert.ok(Object.hasOwn(a.files,m[1]),name+' -> '+m[1]);
 const original=fs.readFileSync(path.join(root,'tools/package6-document-flow-runtime-firestore-loader-source.mjs'));
 assert.equal(hash(original),built.manifest.basePin);
 assert.equal(hash(fs.readFileSync(path.join(root,'tools/package6-document-flow-runtime-storage-upload-loader-source.mjs'))),'09e8727cf854e4857d6e060a1425e88465ab76aca2e7d7e95831f12c7b69027b');
 assert.deepEqual(built.manifest.classSources,classes);
 for(const key of ['executionReady','nativeQualified','ownershipCredit','cleanupReady'])assert.equal(built.manifest[key],false);
});

function clockPorts(){let time=0n;return {wallClock:{now:()=>1000},monotonicClock:{bigint:()=>time},timers:{setTimeout(){return {};},clearTimeout(){}}};}
test('owned clock is inert, privately retained by current loader and closes before shared containment',()=>{
 const x=memoryLoader();x.loader.collect();x.loader.collectSession();const clock=x.loader.prepareSessionClock(clockPorts());
 assert.equal(x.loader.diagnostic().sessionClock.attempted,false);assert.equal(clock.now(),1000);
 clock.close();x.loader.close();assert.equal(x.loader.diagnostic().restoredHookCount,4);
 assert.ok(built.files['package6-document-session-clock-source.mjs']);assert.equal(built.manifest.clockSourceSha256,hash(built.files['package6-document-session-clock-source.mjs']));
});
test('missing clock closure retains shared loader hooks and preserves failed closure credit',()=>{
 const x=memoryLoader();x.loader.collect();x.loader.collectSession();const clock=x.loader.prepareSessionClock(clockPorts());
 assert.throws(()=>x.loader.close(),/DENIED/);assert.equal(x.ModelModule._load,x.loader.load);assert.equal(x.loader.diagnostic().restoredHookCount,0);
 clock.close();assert.throws(()=>x.loader.close(),/DENIED/);assert.equal(x.loader.diagnostic().restoredHookCount,4);
});
test('owned clock cannot be added before class admission or replaced by a second preparation',()=>{
 const x=memoryLoader();x.loader.collect();assert.throws(()=>x.loader.prepareSessionClock(clockPorts()),/DENIED/);
 const y=memoryLoader();y.loader.collect();y.loader.collectSession();const clock=y.loader.prepareSessionClock(clockPorts());
 assert.throws(()=>y.loader.prepareSessionClock(clockPorts()),/DENIED/);clock.close();assert.throws(()=>y.loader.close(),/DENIED/);
});

test('one original guard collects 15 database and six session classes then preloads ESM shims and closes in order',()=>{
 const x=memoryLoader();assert.equal(Object.keys(x.loader.collect()).length,15);
 const exports=x.loader.collectSession();assert.equal(Object.isFrozen(exports),true);assert.deepEqual(Object.keys(exports),classes.map(row=>row[0]));
 assert.equal(x.counters.constructed,21);for(const name of Object.keys(exports))assert.equal(exports[name],x.ModelModule._cache[sessionAbsolute(name)].exports[name]);
 const esm=x.loader.prepareSessionSource();esm.preloadCjs();assert.equal(x.counters.constructed,23);
 assert.equal(esm.diagnostic().preloadedCjs,2);assert.equal(esm.diagnostic().hookInstalled,false);
 assert.equal(x.loader.assertCurrent(),true);
 // Observe exact retained TEXT in the existing callback model; no import or
 // actual module registration. Source preparation alone cannot claim a close.
 const retained=JSON.parse(fs.readFileSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-firestore-host-r04/retained-source.json','utf8'));
 const sourceUrl=n=>pathToFileURL(path.win32.join(retained.root,'.pnpm/node-fetch@3.3.2/node_modules/node-fetch/src/'+n)).href;
 for(const [name,spec,parent]of [['index.js','node-fetch',pathToFileURL(sessionAbsolute('Gaxios')).href],['response.js','./response.js',sourceUrl('index.js')],['body.js','./body.js',sourceUrl('index.js')]]){
  const target=sourceUrl(name),context={parentURL:parent,conditions:['node','import'],importAttributes:{}};
  esm.hooks.resolve(spec,context,()=>({url:target,format:'module'}));
  esm.hooks.load(target,{format:'module',conditions:['node','import'],importAttributes:{}},()=>({format:'module',source:fs.readFileSync(new URL(target))}));
 }
 esm.close();x.loader.close();
 const d=x.loader.diagnostic();assert.equal(d.phase,'CLOSED');assert.equal(d.restoredHookCount,4);assert.equal(d.requiredExports,15);assert.equal(d.requiredSessionExports,6);
 assert.equal(d.sessionExportProvenance,false);assert.equal(d.sessionInstanceProvenance,false);assert.equal(Object.keys(x.ModelModule._cache).length,23);
});

test('transitively observed session module is reused through the same allocation; no second loader or duplicate evaluation',()=>{
 const x=memoryLoader({}, {onEvaluate(filename,record,M){if(canon(filename)===canon(absolute('index.js')))M._load(sessionAbsolute('Gaxios'),record,false);}});
 x.loader.collect();const original=x.ModelModule._cache[sessionAbsolute('Gaxios')].exports.Gaxios;
 assert.equal(x.loader.collectSession().Gaxios,original);assert.equal(x.counters.constructed,21);x.loader.close();
});

test('unobserved cached session class is denied instead of inheriting export credit',()=>{
 const x=memoryLoader();x.loader.collect();const filename=sessionAbsolute('Gaxios');x.ModelModule._cache[filename]=new x.ModelModule(filename);
 assert.throws(()=>x.loader.collectSession(),/DENIED/);assert.equal(x.loader.diagnostic().requiredSessionExports,0);assert.throws(()=>x.loader.close(),/DENIED/);
 assert.equal(x.loader.diagnostic().restoredHookCount,4);assert.ok(x.ModelModule._cache[filename]);
});

test('Auth loaded transitively during database collection is protected before later session collection',()=>{
 const x=memoryLoader({}, {onEvaluate(filename,record,M){if(canon(filename)===canon(absolute('index.js')))M._load(sessionAbsolute('OAuth2Client'),record,false);}});
 x.loader.collect();x.ModelModule._cache[sessionAbsolute('OAuth2Client')].exports.OAuth2Client.prototype.request=()=>{};
 assert.throws(()=>x.loader.collectSession(),/DENIED/);assert.equal(x.loader.diagnostic().requiredSessionExports,0);assert.throws(()=>x.loader.close(),/DENIED/);
});

test('session constructor getters, lookalike returns and class replacement cannot be collected or silently retried',()=>{
 let gets=0;const bad={};Object.defineProperty(bad,'File',{get(){gets++;return class {};}});
 for(const setup of [()=>memoryLoader({File:bad}),()=>memoryLoader({}, {returned(value,record){return record.filename===sessionAbsolute('File')?{}:value;}})]){
  const x=setup();x.loader.collect();assert.throws(()=>x.loader.collectSession(),/DENIED/);assert.throws(()=>x.loader.collectSession(),/DENIED/);
  assert.equal(x.loader.diagnostic().sessionSourcePrepared,false);assert.throws(()=>x.loader.close(),/DENIED/);
 }
 assert.equal(gets,0);
});

test('post-collection inherited Auth or Gaxios method changes fail before source preparation',()=>{
 for(const name of ['OAuth2Client','Gaxios']){
  class Parent{request(){}}class Child extends Parent{}
  const x=memoryLoader({[name]:{[name]:Child}});x.loader.collect();x.loader.collectSession();Parent.prototype.request=()=>{};
  assert.throws(()=>x.loader.prepareSessionSource(),/DENIED/);assert.equal(x.loader.diagnostic().sessionSourcePrepared,false);assert.throws(()=>x.loader.close(),/DENIED/);
 }
});

test('second session collection or pre-collection source preparation latches failure without a native operation',()=>{
 const early=memoryLoader();early.loader.collect();assert.throws(()=>early.loader.prepareSessionSource(),/DENIED/);assert.equal(early.counters.constructed,15);
 const twice=memoryLoader();twice.loader.collect();twice.loader.collectSession();assert.throws(()=>twice.loader.collectSession(),/DENIED/);assert.equal(twice.counters.constructed,21);
 for(const x of [early,twice]){assert.throws(()=>x.loader.close(),/DENIED/);assert.equal(x.loader.diagnostic().restoredHookCount,4);}
});

test('unclosed ESM source retains CJS containment; subsequent failed close preserves primary and closure evidence',()=>{
 const x=memoryLoader();x.loader.collect();x.loader.collectSession();const esm=x.loader.prepareSessionSource();esm.preloadCjs();
 assert.throws(()=>x.loader.close(),/DENIED/);assert.equal(x.ModelModule._load,x.loader.load);assert.equal(x.loader.diagnostic().restoredHookCount,0);
 assert.throws(()=>esm.close(),/DENIED/);assert.equal(esm.diagnostic().closed,true);
 assert.throws(()=>x.loader.close(),/DENIED/);assert.equal(x.loader.diagnostic().primary,'SESSION_SOURCE_NOT_CLOSED');assert.equal(x.loader.diagnostic().restoredHookCount,4);
});

test('Auth construction refuses early or caller-supplied transport without collected source and leaves SDK constructors unused',()=>{
 for(const withSource of [false,true]){
  const x=memoryLoader();x.loader.collect();x.loader.collectSession();const esm=withSource?x.loader.prepareSessionSource():null;
  const count=x.counters.constructed;
  assert.throws(()=>x.loader.prepareSessionAuth({plan:{},authorizationId:'synthetic',transport:{},now:()=>0,maxBodyBytes:1024}),/DENIED/);
  assert.equal(x.counters.constructed,count);assert.equal(x.loader.diagnostic().sessionAuth,null);
  assert.equal(x.loader.diagnostic().primary,withSource?'UNOBSERVED_AUTH_TRANSPORT':'SESSION_AUTH_ORDER');
  assert.throws(()=>x.loader.prepareSessionAuth({}),/DENIED/);
  if(esm)assert.throws(()=>esm.close(),/DENIED/);assert.throws(()=>x.loader.close(),/DENIED/);
 }
});

test('Auth scope follows the same privately collected ESM lease before construction and at later awaits',async()=>{
 // Only the ESM/Auth boundary is replaced with inert module ports; the current
 // generated loader, private lease association and original CJS model stay real.
 const portsUrl=data(`export const state={current:true,collected:false,constructs:0,transport:Object.freeze({})};
 export function prepareDocumentSessionEsmSourceGuard(){return {diagnostic:()=>({collected:state.collected}),async collectExports(){state.collected=true;return {
 assertCurrent(){if(!state.current)throw Error('SYNTHETIC_LEASE_RETIRED');return true;},attachTransport(){return state.transport;}};}};}
 export function createDocumentSessionAuthBinding(input){state.constructs++;state.assertScope=input.assertScope;input.assertScope();return Object.freeze({diagnostic:()=>({closed:false})});}`);
 let variant=once(generated,"from '"+url('tools/package6-document-session-esm-source-guard.mjs')+"'","from '"+portsUrl+"'");
 variant=once(variant,"from '"+url('tools/package6-document-session-auth-source.mjs')+"'","from '"+portsUrl+"'");
 const setup=once(prefix,moduleUrl,data(variant));
 const {memoryLoader:model}=await import(data(setup+'\nexport {memoryLoader};'));
 const {state}=await import(portsUrl);
 for(const retiredBefore of [true,false]){
  state.current=true;state.collected=false;state.constructs=0;const x=model();x.loader.collect();x.loader.collectSession();
  const source=x.loader.prepareSessionSource(),lease=await source.collectExports();lease.attachTransport({});
  state.current=!retiredBefore;
  const input={plan:{},authorizationId:'synthetic',transport:state.transport,now:()=>0,maxBodyBytes:1024};
  if(retiredBefore){assert.throws(()=>x.loader.prepareSessionAuth(input),/DENIED/);assert.equal(state.constructs,0);}
  else{x.loader.prepareSessionAuth(input);assert.equal(state.constructs,1);assert.equal(state.assertScope(),true);state.current=false;assert.throws(()=>state.assertScope(),/SYNTHETIC_LEASE_RETIRED/);}
 }
});
test('one privately owned clock binds source transport and Auth and rejects substitution or later drift',async()=>{
 const portsUrl=data(`export const state={collected:false,constructs:0,transport:Object.freeze({})};
 export function prepareDocumentSessionEsmSourceGuard(){return {diagnostic:()=>({collected:state.collected}),async collectExports(){state.collected=true;return {
 assertCurrent(){return true;},attachTransport(input){state.lifecycle=input.lifecycle;return state.transport;}};}};}
 export function createDocumentSessionAuthBinding(input){state.constructs++;state.assertScope=input.assertScope;state.now=input.now;input.assertScope();return Object.freeze({diagnostic:()=>({closed:false})});}`);
 let variant=once(generated,"from '"+url('tools/package6-document-session-esm-source-guard.mjs')+"'","from '"+portsUrl+"'");
 variant=once(variant,"from '"+url('tools/package6-document-session-auth-source.mjs')+"'","from '"+portsUrl+"'");
 const {memoryLoader:model}=await import(data(once(prefix,moduleUrl,data(variant))+'\nexport {memoryLoader};'));
 const {state}=await import(portsUrl);
 for(const mode of ['transport','auth','drift']){
  state.collected=false;state.constructs=0;const x=model();x.loader.collect();x.loader.collectSession();
  const p=clockPorts(),clock=x.loader.prepareSessionClock(p),lease=await x.loader.prepareSessionSource().collectExports();
  const lifecycle={now:clock.now,schedule:clock.schedule,cancel:clock.cancel};
  if(mode==='transport'){lifecycle.now=()=>1000;assert.throws(()=>lease.attachTransport({lifecycle}),/DENIED/);assert.equal(state.constructs,0);continue;}
  lease.attachTransport({lifecycle});const input={plan:{},authorizationId:'synthetic',transport:state.transport,now:mode==='auth'?()=>1000:clock.now,maxBodyBytes:1024};
  if(mode==='auth'){assert.throws(()=>x.loader.prepareSessionAuth(input),/DENIED/);assert.equal(state.constructs,0);continue;}
  x.loader.prepareSessionAuth(input);assert.equal(state.now,state.lifecycle.now);assert.equal(state.assertScope(),true);
  p.monotonicClock.bigint=()=>0n;assert.throws(()=>state.assertScope(),/DENIED/);
 }
});
