// Synthetic builtin/fixed-module ports ONLY. Never imports the emitted runner.
import test from 'node:test';import assert from 'node:assert/strict';import vm from 'node:vm';
import fs from 'node:fs';import path from 'node:path';
import {verifyRetainedSourceIdentity} from '../tools/package6-retained-source-identity.mjs';
import {buildDocumentSessionCollectionRunnerSource as build} from '../tools/package6-document-session-collection-runner-source.mjs';
const built=build(),source=built.files[built.manifest.entry],denied={message:'P6_SESSION_COLLECTION_RUNNER_DENIED'};
async function fixture(failAt=null){
 const events=[];let loaderClosed=false,esmClosed=false,clockClosed=false,blocked=0;
 const step=n=>{events.push(n);if(n===failAt)throw Error('private failure');};
 const moduleApi={};const retained={model:true};const bytes=Buffer.alloc(657554,32);bytes.write('{}');
 const io={lstatSync:()=>({isFile:()=>true,isSymbolicLink:()=>false,size:657554}),realpathSync:p=>p,readFileSync:()=>bytes};
 const host={moduleApi,sourceIo:io,clockInputs:{model:true},assertCaptured(){step('host.check');return true;},installLoader(l){assert.equal(l,loader);step('host.install');},closeLoader(){step('host.close');loaderClosed=true;}};
 const guard={postflight(){step('guard.check');}};
 const clock={now(){step('clock.now');return 1;},close(){step('clock.close');clockClosed=true;},diagnostic:()=>({closed:clockClosed,unsafe:false,active:false})};
 const lease={assertCurrent(){step('lease.check');return true;},close(){step('lease.close');esmClosed=true;},attachTransport(){throw Error('forbidden');}};
 const esm={preloadCjs(){step('esm.preload');},async collectExports(){step('esm.collect');return lease;},close(){step('esm.close');esmClosed=true;},diagnostic:()=>({closed:esmClosed,unsafe:false,hookInstalled:!esmClosed,collectorPending:false,collected:true})};
 const loader={collect(){step('loader.collect');},collectSession(){step('loader.session');},prepareSessionClock(i){assert.equal(i,host.clockInputs);step('loader.clock');return clock;},prepareSessionSource(){step('loader.source');return esm;},diagnostic:()=>({phase:loaderClosed?'CLOSED':'COLLECTED',unsafe:false,restoredHookCount:loaderClosed?4:0,requiredExports:15,requiredSessionExports:6,hostPrepared:false})};
 const fn=()=>{throw Error('native port must not execute');},plain=keys=>Object.fromEntries(keys.map(k=>[k,fn]));
 const dns=plain(['lookup','resolve','resolve4','resolve6','reverse']);dns.promises={...dns};
 const modules={
  'node:module':{isBuiltin:fn,syncBuiltinESMExports(){step('network.sync');}},
  'node:net':{default:{Socket:{prototype:{connect:fn}},Server:{prototype:{listen:fn}}}},'node:tls':{default:{connect:fn}},
  'node:http':{default:{request:fn,get:fn}},'node:https':{default:{request:fn,get:fn}},'node:http2':{default:{connect:fn}},'node:dgram':{default:{createSocket:fn}},'node:dns':{default:dns},
  'node:child_process':{default:plain(['spawn','spawnSync','exec','execSync','execFile','execFileSync','fork'])},'node:worker_threads':{default:{Worker:fn}},
  'node:crypto':{createHash:()=>({update:()=>({digest:()=> '627b0eb5e754c4298eaaffd1418e83e6aa0f0ce545e2875098099753dded20ee'})})},
  './package6-document-session-collection-admission.generated.mjs':{admitDocumentSessionCollectionHost(){step('admit');return host;}},
  './package6-document-journey-session-loader.generated.mjs':{createDocumentJourneySessionLoader(o){assert.equal(o.sourceGuard,guard);assert.equal(o.io,io);assert.equal(o.moduleApi,moduleApi);step('loader.create');return loader;}},
  './package6-document-session-covered-load.generated.mjs':{createProviderCoveredLoadGuard(o){assert.equal(o.io,io);assert.equal(o.moduleApi,moduleApi);step('guard.create');return guard;}},
  './package6-retained-source-identity.mjs':{verifyRetainedSourceIdentity(){step('identity');return {identitySha256:'e65f1674749998c4ff057745a8003fbda48a4fe03a714a6b830e683182c014f8'};}},
  './package8-native-sdk-network-deny.mjs':{installNativeSdkNetworkDeny(slots){assert.equal(slots.length,28);assert.ok(slots.every(s=>typeof s.owner[s.key]==='function'));step('network.install');return {blocked:()=>blocked};}}
 };
 const context=vm.createContext({Buffer,fetch:fn});const m=new vm.SourceTextModule(source,{context});
 await m.link(spec=>{assert.ok(modules[spec],spec);const values=modules[spec];return new vm.SyntheticModule(Object.keys(values),function(){for(const [k,v]of Object.entries(values))this.setExport(k,v);},{context});});await m.evaluate();
 return {run:m.namespace.collectDocumentSessionClasses,events,io,loader,esm,lease,setBlocked(){blocked=1;}};
}
test('inactive runner composes exact collection order with no Auth constructor transport or native credit',async()=>{
 const f=await fixture();assert.deepEqual(f.events,[]);const r=await f.run({});assert.equal(r.sessionClasses,6);assert.equal(r.nativeQualified,false);assert.equal(r.authConstructed,false);
 const order=['admit','network.install','network.sync','identity','guard.create','loader.create','host.install','loader.collect','loader.session','loader.clock','clock.now','loader.source','esm.preload','esm.collect','lease.check','lease.close','esm.close','clock.close','host.close'];
 assert.deepEqual(f.events.filter(x=>!['host.check','guard.check'].includes(x)),order);await assert.rejects(f.run({}),denied);
});
for(const point of ['admit','network.install','identity','host.install','loader.collect','loader.session','loader.clock','esm.preload','esm.collect','lease.check'])test('failure remains denied at '+point,async()=>{
 const f=await fixture(point);await assert.rejects(f.run({}),denied);
 if(f.events.includes('host.install'))assert.ok(f.events.includes('host.close'));
 if(f.events.includes('loader.source'))assert.ok(f.events.includes('clock.close'));
 await assert.rejects(f.run({}),denied);
});
for(const point of ['lease.close','esm.close','clock.close','host.close'])test('independent close attempts preserve failure from '+point,async()=>{
 const f=await fixture(point);await assert.rejects(f.run({}),denied);for(const name of ['lease.close','esm.close','clock.close','host.close'])assert.ok(f.events.includes(name));
});
test('blocked network diagnostic cannot receive successful collection result',async()=>{const f=await fixture();f.setBlocked();await assert.rejects(f.run({}),denied);assert.ok(!f.events.includes('loader.create'));});
test('wrong retained bytes length fail before constructing any loader',async()=>{const f=await fixture();f.io.readFileSync=()=>Buffer.from('{}');await assert.rejects(f.run({}),denied);assert.ok(!f.events.includes('loader.create'));});
test('source contains exact reviewed guard slice but no executable old main',()=>{
 const g=built.files['package6-document-session-covered-load.generated.mjs'];assert.ok(g.includes('export function createProviderCoveredLoadGuard'));assert.ok(!g.includes('generateKeyPairSync'));assert.ok(!g.includes('PROCESS_PROOF'));assert.ok(!source.includes('prepareSessionAuth('));assert.ok(!source.includes('attachTransport('));assert.ok(!source.includes('prepareHost('));assert.equal(built.manifest.executionReady,false);
});
test('actual emitted covered guard preserves both approved missing-dependency exceptions',async()=>{
 const code=built.files['package6-document-session-covered-load.generated.mjs'];
 const m=new vm.SourceTextModule(code);await m.link(async spec=>{
  const values=spec==='./package6-retained-source-identity.mjs'?{verifyRetainedSourceIdentity}:await import(spec);
  return new vm.SyntheticModule(Object.keys(values),function(){for(const [k,v]of Object.entries(values))this.setExport(k,v);});
 });await m.evaluate();
 const retained=JSON.parse(fs.readFileSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-firestore-host-r04/retained-source.json','utf8'));
 const cases=[['supports-color','.pnpm/debug@4.4.3/node_modules/debug/src/node.js','supportsColor'],['../../package.json','.pnpm/google-gax@6.12.1/node_modules/google-gax/build/src/observability/metadataResolver.js','gaxMetadata']];
 for(const [specifier,relative,key]of cases){
  const missing=Object.assign(Error('synthetic missing'),{code:'MODULE_NOT_FOUND'});let loads=0;
  const moduleApi={_resolveFilename(){throw missing;},_load(){loads++;throw Error('must not load');}};
  const guard=m.namespace.createProviderCoveredLoadGuard({moduleApi,retained});
  assert.throws(()=>guard.load(specifier,{filename:path.resolve(retained.root,relative)},false),error=>error===missing);
  assert.equal(loads,0);assert.equal(guard.denied(),0);assert.equal(guard.negativeCounts()[key],1);guard.postflight();
 }
});
test('runner reachable static closure is present and parses without linking or evaluation',()=>{
 const visited=new Set();function visit(name){if(visited.has(name))return;visited.add(name);assert.ok(Object.hasOwn(built.files,name),name);
  const module=new vm.SourceTextModule(built.files[name]);for(const spec of module.dependencySpecifiers){if(spec.startsWith('node:'))continue;assert.ok(spec.startsWith('./'),spec);visit(spec.slice(2));}
 }visit(built.manifest.entry);assert.ok(visited.has('package6-document-session-esm-source-guard.mjs'));assert.ok(visited.has('package6-document-session-covered-load.generated.mjs'));
});
