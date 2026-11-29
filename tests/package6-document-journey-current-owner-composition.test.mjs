// Existing canonical fixture extended with actual actor owner. All IO remains modeled.
// All modeled doc/transaction/query reads cross actual transport hooks; snapshot
// delivery, stream contents, SDK/channel behavior and timing remain unqualified.
import {createHash} from 'node:crypto';import fs from 'node:fs';import assert from 'node:assert/strict';import test from 'node:test';
import {buildDocumentJourneyCurrentOwnerSource,CURRENT_JOURNEY_BUNDLE} from '../tools/package6-document-journey-current-owner-source.mjs';
const built=buildDocumentJourneyCurrentOwnerSource();
function adapt(source,urls){
 const once=(a,b)=>{assert.equal(source.split(a).length,2,a);source=source.replace(a,()=>b);};
 source=`import {EventEmitter} from 'node:events';\nimport {createDocumentJourneyOwnedRuntime} from '${urls.owner}';\nimport {createDocumentJourneyActorIo} from '${urls.actorIo}';\nimport {createDocumentJourneyJournalIo} from '${urls.journalIo}';\n`+source;
 once('failConsumeAck=false,','onOwnerReport=()=>{},failActorCommit=false,failConsumeAck=false,');
 once('controller=createDocumentJourneyNativeController({','controller=createDocumentJourneyOwnedRuntime({');
 once('const nativeFactories=createDocumentJourneyNativeFactories(),seedLines=[];',`const nativeFactories=createDocumentJourneyNativeFactories(),seedLines=[];let scopeCalls=0,preparedCalls=0;const phases=[],journalAdapters=[],scopeCallers={};`);
 once('assertScope:()=>true,\n    seedData:', 'assertScope:()=>{scopeCalls++;const names=new Error().stack.split(String.fromCharCode(10)).slice(1,7).map(line=>{const match=/^\\s*at ([A-Za-z_$][A-Za-z0-9_$ .<>]*) \\(/.exec(line);return match?match[1]:"anonymous";}).join(" > ");scopeCallers[names]=(scopeCallers[names]||0)+1;return true;},\n    seedData:');
 once('  await controller.prepare();', '  await controller.prepare();preparedCalls=scopeCalls;');
 once('  return {controller,seedLines,assembly,modules,classes:', '  return {controller,seedLines,actorLines,phases,journalAdapters,authority:()=>({prepared:preparedCalls,total:scopeCalls}),scopeCallers:()=>({...scopeCallers}),assembly,modules,classes:');
 once('    seedData:{...intake,', '    actorIo,report:value=>{phases.push(value);onOwnerReport(value,{db,records,history});},seedData:{...intake,');
 once('  const memoryIo=target=>({openSync:()=>7,writeSync(fd,bytes){target.push(bytes.toString());return bytes.length;},fsyncSync(){},closeSync(){}});',`  const memoryIo=target=>{let data=Buffer.alloc(0);const stat=()=>({dev:2n,ino:18014398510134857n,size:BigInt(data.length),isFile:()=>true,isSymbolicLink:()=>false});const adapter=createDocumentJourneyJournalIo({openSync:()=>7,writeSync(fd,b){target.push(b.toString());data=Buffer.concat([data,b]);return b.length;},fsyncSync(){},closeSync(){},fstatSync:stat,lstatSync:stat,readFileSync:()=>Buffer.from(data)},{kind:target===seedLines?'seed':'journey'});journalAdapters.push(adapter);return adapter.io;};`);
 once('  const env={GCLOUD_PROJECT:',`  const actorLines=[];let actorBytes=Buffer.alloc(0);const actorStat=()=>({dev:1n,ino:18014398510134855n,size:BigInt(actorBytes.length),isFile:()=>true,isSymbolicLink:()=>false});
  const actorIo=createDocumentJourneyActorIo({openSync:()=>9,writeSync(fd,b){actorBytes=Buffer.concat([actorBytes,b]);actorLines.push(b.toString());return b.length;},fsyncSync(){},closeSync(){},fstatSync:actorStat,lstatSync:actorStat,readFileSync:()=>Buffer.from(actorBytes)});
  const env={GCLOUD_PROJECT:`);
 once('    async get(){return snap(this.path);}',`    async get(){{const stream=await db.requestStream('batchGetDocuments',false,{database,documents:[prefix+this.path]},'actor-read-'+(++actorReadTag));stream.emit('end');if(this.path.startsWith('users/')){const s=new DocumentSnapshot(this.path);s._ref=this;return s;}return snap(this.path);}}`);
 once('    async get(ref){assert.equal(this.pending.length,0);this.reads++;return snap(ref.path);}',`    async get(ref){assert.equal(this.pending.length,0);const request={database,documents:[prefix+ref.path],...(this.reads?{transaction:Buffer.from([1,this.id])}:{newTransaction:{readWrite:{}}})};this.reads++;const stream=await db.requestStream('batchGetDocuments',false,request,'tx-read-'+(++actorReadTag));stream.emit('end');return snap(ref.path);}`);
 once('async get(){queryDispatches++;const o=this._queryOptions;return new QuerySnapshot(',`async get(){queryDispatches++;const o=this._queryOptions,filters=o.filters.map(f=>({fieldFilter:{field:{fieldPath:f.field.segments.join('.')},op:f.op,value:encode(f.value)}}));const request={parent:database+'/documents',structuredQuery:{from:[{collectionId:o.collectionId}],where:filters.length===1?filters[0]:{compositeFilter:{op:'AND',filters}},limit:{value:o.limit}}};const stream=await db.requestStream('runQuery',false,request,'query-read-'+(++actorReadTag));stream.emit('end');return new QuerySnapshot(`);
 once('  const records=f.rows;', `  const previous=f.identity.uid,officeUid='synthetic-office-1';f.users.delete(previous);f.rows.delete('users/'+previous);f.identity.uid=officeUid;Object.assign(f.identity.user,{uid:officeUid,email:officeUid+'@example.invalid'});Object.assign(f.identity.profile,{uid:officeUid,email:officeUid+'@example.invalid'});f.identity.auth.uid=officeUid;f.identity.auth.token.email=officeUid+'@example.invalid';f.users.set(officeUid,f.identity.user);for(const uid of [officeUid,'synthetic-admin-2','synthetic-employee-3']){f.users.get(uid).email=uid+'@example.invalid';f.rows.delete('users/'+uid);}const records=f.rows;`);
 once('    createTransport:()=>modeledTransport','    createTransport:input=>nativeFactories.createTransport(input)');
 once('  class Db{',`  let actorReadTag=0;
  class Db{`);
 once('    async request(method,request){',`    createCallOptions(){return {otherArgs:{headers:{}}};}
    async _retry(name,tag,op){return op();}
    requestStream(name,bidi,request,tag){this.createCallOptions(name);return this._retry(name,tag,async()=>new EventEmitter());}
    async request(method,request){if(Object.hasOwn(this,'createCallOptions'))this.createCallOptions(method);if(failActorCommit&&request.writes.length===3&&request.writes.every(w=>w.update.name.includes('/users/')))throw Error('MODEL_ACTOR_DISPATCH_FAILURE');`);
 once('const {buildDocumentDownloadLockSource}=await load(\'tools/package6-document-download-lock-source.mjs\');const built=buildDocumentDownloadLockSource();',"const {buildDocumentCertificationSource}=await load('tools/package6-document-certification-source.mjs');const built=buildDocumentCertificationSource();");
 return source;
}
const original=new URL('./package6-document-journey-native-controller-composition.test.mjs',import.meta.url);
const baseline=fs.readFileSync(original);assert.equal(createHash('sha256').update(baseline).digest('hex'),'cc211c642a79eba1c5286439489a6e64c8ede0012a36899639f0b371845a3adb');
let s=baseline.toString('utf8');const cutoff=s.indexOf("test('new controller");assert.ok(cutoff>0);s=s.slice(0,cutoff);
function edit(a,b){assert.equal(s.split(a).length,2,a);s=s.replace(a,()=>b);}
edit("import {buildDocumentJourneyNativeHostFactoriesSource} from '../tools/package6-document-journey-native-host-factories-source.mjs';","import {buildDocumentJourneyCurrentOwnerSource as buildDocumentJourneyNativeHostFactoriesSource} from '../tools/package6-document-journey-current-owner-source.mjs';");
edit("import {runDocumentJourneyDirectHandlers,createDocumentJourneyModeledPorts} from '../tools/package6-document-journey-native-direct-runner.mjs';",'');
const la=s.indexOf('function link(name)'),lb=s.indexOf('const factoryUrl=',la);assert.ok(la>=0&&lb>la);assert.equal(s.split('function link(name)').length,2);
s=s.slice(0,la)+`function link(name){if(urls.has(name))return urls.get(name);const source=built.files[name].replace(/(^|[;\\n])(import\\s+[^;\\n]+?\\s+from\\s+)(['"])([^'"]+)\\3/g,(all,start,prefix,q,spec)=>spec.startsWith('node:')?all:start+prefix+JSON.stringify(spec.startsWith('./')&&built.files[spec.slice(2)]?link(spec.slice(2)):new URL('../tools/'+spec,${JSON.stringify(original.href)}).href));const url='data:text/javascript;base64,'+Buffer.from(source).toString('base64');urls.set(name,url);return url;}\n`+s.slice(lb);
edit('const factoryUrl=link(built.manifest.factoryEntry);',"const factoryUrl=link(built.manifest.factoryEntry),controllerUrl=link('package6-document-journey-native-controller.mjs');const {runDocumentJourneyDirectHandlers}=await import(link('package6-document-journey-native-direct-runner.mjs'));");
edit("${new URL('../tools/package6-document-journey-native-controller.mjs',import.meta.url).href}",'${controllerUrl}');
const marker='const {createDocumentHookHostFixture:fixture}=await import(';
assert.equal(s.split(marker).length,2);
edit(marker,`source=(${adapt.toString()})(source,{owner:link('package6-document-journey-native-owned.mjs'),actorIo:link('package6-document-journey-actor-io.mjs'),journalIo:link('package6-document-journey-native-journal-io.mjs')});\n`+marker);
s=s.replaceAll("',import.meta.url);'","'__KEEP_IMPORT_META_NEEDLE__'");
s=s.replaceAll('import.meta.url',JSON.stringify(original.href)).replaceAll("'__KEEP_IMPORT_META_NEEDLE__'","',import.meta.url);'").replace(/from '([^']+)'/g,(all,p)=>p.startsWith('.')?`from '${new URL(p,original).href}'`:all);
s+='\nexport {fixture,runDocumentJourneyDirectHandlers,loadDocumentHost};';
let api;try{api=await import('data:text/javascript;base64,'+Buffer.from(s).toString('base64'));}catch(e){e.stack=e.stack?.replace(/data:text\/javascript;base64,[^\s)]+/g,'[generated]');throw e;}
test('current47 host actual owner and canonical31-write flow compose without certificate execution',async()=>{
 const x=await api.fixture();let result;let driverCalls=0;
 try{const runtime={...x.controller,hostDependencies:()=>x.f.options,diagnostic:()=>({runtime:x.controller.diagnostic()})};
 result=await api.runDocumentJourneyDirectHandlers({runtime,plan:x.plan,fixture:x.f,assertScope:()=>{driverCalls++;return true;},loadDocumentHost:api.loadDocumentHost});
 assert.equal(result.result.canonical.applicationWrites,31);assert.equal(result.result.canonical.seedWrites,1);assert.equal(result.result.canonical.trackedPaths,13);assert.equal(result.result.canonical.auditPaths,8);assert.equal(result.result.actorProfileCreates,3);
 assert.equal(x.controller.diagnostic().actorReads,9);assert.equal(x.controller.diagnostic().actorBinding.restored,true);
 assert.equal(JSON.parse(x.actorLines[0]).bundleSha256,CURRENT_JOURNEY_BUNDLE);assert.equal(x.actorLines.length,3);
 assert.equal(x.plan.bundleSha256,CURRENT_JOURNEY_BUNDLE);assert.equal(x.built.manifest.files.length,47);assert.equal(x.built.manifest.routes.length,14);
 assert.equal(x.history.flat().length,35);assert.equal(x.f.counts().deleteAttempts,0);
 const transport=x.controller.diagnostic().canonical.transport;assert.equal(transport.readCalls,157);assert.equal(transport.optionCalls,176);assert.equal(transport.queryCalls,6);assert.equal(transport.pending,0);assert.equal(transport.openStreams,0);
 assert.deepEqual(x.authority(),{prepared:156,total:1418});assert.equal(driverCalls,35);
 console.log('CURRENT_OWNER_COUNTS '+JSON.stringify({...x.authority(),driverCalls}));
 const callers=x.scopeCallers();assert.equal(Object.values(callers).reduce((a,b)=>a+b,0),1418);
 assert.ok(Object.keys(callers).every(name=>/^[A-Za-z0-9_$ .<>]+$/.test(name)));
 console.log('CURRENT_OWNER_CALLERS '+JSON.stringify(callers));
 }finally{x.controller.close();}
 assert.deepEqual(x.phases,['ACTOR_PREPARE','ACTOR_SEED','CANONICAL_PREPARE','READY']);for(const io of x.journalAdapters)assert.equal(io.verifyClosed().exactReadback,true);
 assert.equal(x.controller.diagnostic().closed,true);assert.equal(x.assembly.diagnostic().batchRestored,true);
});

test('fixed-phase reporter mutation stops before any actor write',async()=>{
 let observed;
 await assert.rejects(api.fixture({onOwnerReport(phase,ports){observed=ports;if(phase==='ACTOR_PREPARE')Object.defineProperty(Object.getPrototypeOf(ports.db),'doc',{value(){throw Error('changed');},configurable:true});}}));
 assert.equal(observed.history.length,0);assert.equal([...observed.records.keys()].filter(p=>p.startsWith('users/')).length,0);
});
test('actor dispatch failure never reaches canonical seed or workflow',async()=>{
 const phases=[];let ports;
 await assert.rejects(api.fixture({failActorCommit:true,onOwnerReport(phase,p){phases.push(phase);ports=p;}}));
 assert.deepEqual(phases,['ACTOR_PREPARE','ACTOR_SEED']);assert.equal(ports.history.length,0);
 assert.equal(Object.hasOwn(ports.db,'request'),true,'failed actor containment remains installed');
});
test('final actor drift withholds full owner completion without another write',async()=>{
 const x=await api.fixture(),before=x.history.flat().length;
 x.records.get('users/synthetic-office-1').disabled=true;
 await assert.rejects(x.controller.validate());assert.equal(x.controller.diagnostic().primary,'ACTOR_FINAL_DRIFT');
 assert.equal(x.history.flat().length,before);assert.equal(before,4);assert.throws(()=>x.controller.close());
});
test('current source keeps explicit false readiness and unchanged canonical budgets',()=>{
 for(const name of ['executionReady','nativeQualified','ownershipCredit','cleanupReady','processShutdownProven','certificationRouteExercised','nativeSourceIoIntegrated'])assert.equal(built.manifest[name],false);
 assert.equal(built.manifest.canonicalApplicationWrites,31);assert.equal(built.manifest.canonicalPaths,13);assert.equal(built.manifest.auditPaths,8);
 for(const name of ['package6-document-journey-native-controller.mjs','package6-document-journey-actor-ledger.mjs']){
 assert.ok(built.files[name].includes(CURRENT_JOURNEY_BUNDLE));assert.ok(!built.files[name].includes("import {LOCK_RUNTIME_BUNDLE}"));}
 assert.ok(built.files['package6-document-journey-native-direct-runner.mjs'].includes('buildDocumentCertificationSource as buildDocumentDownloadLockSource'));
});
