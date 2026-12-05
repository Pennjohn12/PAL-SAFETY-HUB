import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {EventEmitter} from 'node:events';
import {Transform} from 'node:stream';
import {INTAKE_TRANSPORT_SOURCE_PINS} from '../tools/package6-document-intake-runtime-transport.mjs';
import {createDocumentJourneyActorLedger} from '../tools/package6-document-journey-actor-ledger.mjs';
import {installDocumentJourneyActorBinding} from '../tools/package6-document-journey-actor-binding.mjs';
function nativeShape(Type){for(const [name,value]of Object.entries({createCallOptions:function(){return {otherArgs:{headers:{}}};},_retry:async function(name,tag,op){return op();},requestStream:function(name,bidi,request,tag){this.createCallOptions(name);return this._retry(name,tag,async()=>new EventEmitter());}}))if(!Object.hasOwn(Type.prototype,name))Object.defineProperty(Type.prototype,name,{configurable:true,writable:true,value});const db=new Type();db._settings={grpcOptions:{'grpc.enable_retries':0}};return db;}
const DATABASE='projects/pal-safety-hub-staging/databases/(default)';
function fixture(options={}){
 const rows=new Map(),lines=[];let closed=0,reads=0,current=true,ledger;
 const reader=async paths=>{reads++;if(options.read)await options.read(paths);return paths.map(path=>rows.has(path)?{path,exists:true,...structuredClone(rows.get(path))}:{path,exists:false});};
 ledger=createDocumentJourneyActorLedger({owner:'p6document-'+'a'.repeat(32),officeUid:'synthetic-office',adminUid:'synthetic-admin',employeeUid:'synthetic-employee',startedAtMs:1000000,notAfterMs:1060000,readRows:reader,
  assertScope:()=>{options.scope?.(ledger);return current;},writer:{create(text){lines.push(text);options.persist?.(ledger);return true;},append(text){lines.push(text);options.persist?.(ledger);return true;},close(){closed++;}}});
 const request=()=>({database:DATABASE,writes:ledger.rows.map(row=>({update:{name:DATABASE+'/documents/'+row.path,fields:Object.fromEntries(Object.entries(row.data).map(([k,v])=>[k,{[typeof v==='boolean'?'booleanValue':'stringValue']:v}]))},currentDocument:{exists:false}}))});
 const response=()=>({commitTime:{seconds:'1001',nanos:9},writeResults:ledger.rows.map(()=>({updateTime:{seconds:'1001',nanos:8},transformResults:[]}))});
 return {ledger,rows,lines,request,response,setReader(db){let tag=0;options.read=async paths=>{for(const path of paths){const stream=await db.requestStream('batchGetDocuments',false,{database:DATABASE,documents:[DATABASE+'/documents/'+path]},'actor-read-'+(++tag));stream.emit('end');}};},revoke(){current=false;},counts:()=>({reads,closed}),
  async seed(){await ledger.verifyAbsent();const req=request(),token=ledger.beforeCommit(req),res=response();for(const row of ledger.rows)rows.set(row.path,{data:structuredClone(row.data),updateTime:{seconds:'1001',nanos:8}});ledger.afterCommit(token,res);return {req,token,res};}};
}
test('separate three-profile actor ledger journals exact create intent and receipt, validates content and nanosecond versions',async()=>{
 const f=fixture();await f.seed();const result=await f.ledger.validate();assert.equal(result.profileCreates,3);assert.equal(result.authUsersCreated,0);assert.equal(result.nativeQualified,false);assert.equal(f.ledger.diagnostic().canonicalApplicationWrites,0);
 assert.deepEqual(f.lines.map(x=>JSON.parse(x).kind),['ACTOR_SETUP_PLAN','ACTOR_SETUP_REQUEST','ACTOR_SETUP_RESPONSE']);assert.equal(f.ledger.rows[0].data.role,'office');assert.equal(f.ledger.rows[2].data.sensitiveVaultAccess,false);f.ledger.close();assert.equal(f.counts().closed,1);
});
test('occupied actor or reordered reads stop before journal or commit',async()=>{
 const f=fixture();f.rows.set(f.ledger.paths[0],{data:f.ledger.rows[0].data,updateTime:{seconds:'999',nanos:0}});await assert.rejects(f.ledger.verifyAbsent());assert.equal(f.lines.length,0);assert.throws(()=>f.ledger.beforeCommit(f.request()));assert.equal(f.rows.size,1);
});
test('request substitutions cannot widen paths, profiles, create preconditions, transforms or transaction scope',async()=>{
 for(const mutate of [r=>r.writes[0].currentDocument.exists=true,r=>r.writes[0].update.name=DATABASE+'/documents/users/real-person',r=>r.writes[2].update.fields.sensitiveVaultAccess.booleanValue=true,r=>r.writes[0].update.fields.extra={stringValue:'unapproved'},r=>r.writes[0].updateTransforms=[],r=>r.transaction=Buffer.from([1]),r=>r.writes.reverse()]){
  const f=fixture();await f.ledger.verifyAbsent();const req=f.request();mutate(req);assert.throws(()=>f.ledger.beforeCommit(req));assert.equal(f.lines.length,1);assert.equal(f.ledger.diagnostic().unsafe,true);
 }
});
test('forged/replayed receipts, omitted responses and changed request retain pending unsafe evidence',async()=>{
 const f=fixture();await f.ledger.verifyAbsent();const req=f.request(),token=f.ledger.beforeCommit(req);assert.throws(()=>f.ledger.afterCommit({},f.response()));assert.equal(f.ledger.diagnostic().pending,true);assert.throws(()=>f.ledger.close());assert.equal(f.counts().closed,1);
 const g=fixture();await g.ledger.verifyAbsent();const request=g.request(),t=g.ledger.beforeCommit(request);request.writes[0].update.fields.role.stringValue='admin';assert.throws(()=>g.ledger.afterCommit(t,g.response()));assert.equal(g.lines.length,2);
 const h=fixture();const {token:done,res}=await h.seed();assert.throws(()=>h.ledger.afterCommit(done,res));
});
test('commit time bounds and nanosecond-only changed versions fail closed',async()=>{
 for(const mutate of [r=>r.commitTime.seconds='999',r=>r.commitTime.seconds='1061',r=>r.writeResults[0].updateTime.nanos=10,r=>r.writeResults[0].transformResults.push({stringValue:'unexpected'})]){
  const f=fixture();await f.ledger.verifyAbsent();const t=f.ledger.beforeCommit(f.request()),r=f.response();mutate(r);assert.throws(()=>f.ledger.afterCommit(t,r));assert.equal(f.lines.length,2);
 }
 const f=fixture();await f.seed();f.rows.get(f.ledger.paths[1]).updateTime.nanos=9;await assert.rejects(f.ledger.validate());assert.equal(f.ledger.diagnostic().unsafe,true);
 const g=fixture();await g.seed();g.rows.get(g.ledger.paths[0]).data.disabled=true;await assert.rejects(g.ledger.validate());
});
test('getter/proxy request fields are rejected without payload execution',async()=>{
 let calls=0;const f=fixture();await f.ledger.verifyAbsent();const r=f.request();Object.defineProperty(r.writes[0].update.fields,'role',{enumerable:true,get(){calls++;return {stringValue:'office'};}});assert.throws(()=>f.ledger.beforeCommit(r));assert.equal(calls,0);
 const g=fixture();await g.ledger.verifyAbsent();assert.throws(()=>g.ledger.beforeCommit(new Proxy(g.request(),{get(){calls++;throw Error('trap');}})));assert.equal(calls,0);
});
test('overlapping reads cannot clear first owner pending flag or close under read',async()=>{
 let release;const gate=new Promise(r=>release=r),f=fixture({read:()=>gate});const pending=f.ledger.verifyAbsent();await assert.rejects(f.ledger.verifyAbsent());assert.equal(f.ledger.diagnostic().busy,true);assert.throws(()=>f.ledger.close());assert.equal(f.counts().closed,0);release();await assert.rejects(pending);assert.equal(f.ledger.diagnostic().busy,false);assert.throws(()=>f.ledger.close());assert.equal(f.counts().closed,1);
});
test('scope reentry and revoke across read stop before persistent planning',async()=>{
 let tried=false;const f=fixture({scope:ledger=>{if(!tried){tried=true;ledger.verifyAbsent().catch(()=>{});}}});await assert.rejects(f.ledger.verifyAbsent());assert.equal(f.counts().reads,0);assert.equal(f.lines.length,0);
 let release;const gate=new Promise(r=>release=r),g=fixture({read:()=>gate}),p=g.ledger.verifyAbsent();g.revoke();release();await assert.rejects(p);assert.equal(g.lines.length,0);
});
test('native-shaped request seam binds exact dispatched DTO/response and restores for canonical witness',async()=>{
 const f=fixture();let calls=0;
 class Db{async request(method,req){this.createCallOptions(method,arguments[3]);calls++;assert.equal(f.lines.length,2);for(const row of f.ledger.rows)f.rows.set(row.path,{data:{...row.data},updateTime:{seconds:'1001',nanos:8}});return f.response();}}
 const db=nativeShape(Db),binding=installDocumentJourneyActorBinding({db,ledger:f.ledger,assertScope:()=>true}),captured=db.request;f.setReader(db);await f.ledger.verifyAbsent();
 await db.request('commit',f.request(),'actor-seed',undefined);assert.equal(calls,1);assert.equal(f.lines.length,3);await f.ledger.validate();binding.close();assert.equal(Object.hasOwn(db,'request'),false);assert.equal(binding.diagnostic().restored,true);await assert.rejects(captured.call(db,'commit',f.request(),'actor-seed',undefined));assert.equal(calls,1);f.ledger.close();
});
test('binding preserves uncertain receipt and never closes under pending native-shaped RPC',async()=>{
 const f=fixture();let release;const gate=new Promise(r=>release=r);let calls=0;
 class Db{async request(){this.createCallOptions(arguments[0],arguments[3]);calls++;await gate;return f.response();}}
 const db=nativeShape(Db),b=installDocumentJourneyActorBinding({db,ledger:f.ledger,assertScope:()=>true});f.setReader(db);await f.ledger.verifyAbsent();const pending=db.request('commit',f.request(),'actor-seed',undefined);await assert.rejects(db.request('commit',f.request(),'actor-seed',undefined));assert.throws(()=>b.close());assert.equal(b.diagnostic().pending,true);assert.equal(Object.hasOwn(db,'request'),true);release();await assert.rejects(pending);assert.equal(calls,1);assert.throws(()=>b.close());assert.equal(Object.hasOwn(db,'request'),true);assert.equal(f.ledger.diagnostic().pending,true);assert.throws(()=>f.ledger.close());
});
test('journal failure and callback poisoning prevent commit dispatch',async()=>{
 let writes=0;const f=fixture({persist:ledger=>{if(ledger.diagnostic().phase==='PENDING'){writes++;ledger.beforeCommit({});}}});let calls=0;
 class Db{async request(){calls++;return f.response();}}
 const db=nativeShape(Db),b=installDocumentJourneyActorBinding({db,ledger:f.ledger,assertScope:()=>true});f.setReader(db);await f.ledger.verifyAbsent();await assert.rejects(db.request('commit',f.request(),'actor-seed',undefined));assert.equal(writes,1);assert.equal(calls,0);assert.equal(f.ledger.diagnostic().unsafe,true);assert.throws(()=>b.close());assert.throws(()=>f.ledger.close());
});
test('present malformed nanos cannot normalize into omitted zero in receipts or readback',async()=>{
 for(const nanos of [null,undefined,'0',false,NaN,-1,1000000000]){
  for(const target of ['commit','update']){const f=fixture();await f.ledger.verifyAbsent();const t=f.ledger.beforeCommit(f.request()),r=f.response();if(target==='commit')r.commitTime.nanos=nanos;else r.writeResults[0].updateTime.nanos=nanos;assert.throws(()=>f.ledger.afterCommit(t,r));assert.equal(f.lines.length,2);}
  const f=fixture();await f.seed();f.rows.get(f.ledger.paths[0]).updateTime.nanos=nanos;await assert.rejects(f.ledger.validate());
 }
});
test('scope callback cannot widen raw actor request after journal validation before dispatch',async()=>{
 const f=fixture();const raw=f.request();let calls=0;
 class Db{async request(){calls++;return f.response();}}
 const db=nativeShape(Db),b=installDocumentJourneyActorBinding({db,ledger:f.ledger,assertScope:()=>{if(f.ledger.diagnostic().phase==='PENDING')raw.writes[2].update.fields.sensitiveVaultAccess.booleanValue=true;return true;}});f.setReader(db);await f.ledger.verifyAbsent();
 await assert.rejects(db.request('commit',raw,'actor-seed',undefined));assert.equal(calls,0);assert.equal(f.lines.length,2);assert.throws(()=>b.close());assert.equal(Object.hasOwn(db,'request'),true);
});
test('retained request source receives frozen DTO and GAX null retry override, not upstream retry options',async()=>{
 const file='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src/index.js';
 const bytes=fs.readFileSync(file);assert.equal(bytes.length,INTAKE_TRANSPORT_SOURCE_PINS.index[0]);assert.equal(createHash('sha256').update(bytes).digest('hex'),INTAKE_TRANSPORT_SOURCE_PINS.index[1]);
 const source=bytes.toString(),start=source.indexOf('    request(methodName, request, requestTag, retryCodes) {'),end=source.indexOf('\n    /**',start);
 assert.ok(start>0&&end>start);
 // Evaluate only the pinned retained method with modeled pool/logger, never
 // the SDK module graph, credentials, real GAX transport or socket.
 const Db=new Function('logger_1','return class Db{'+source.slice(start,end)+'}')({logger(){}}),f=fixture();
 const db=nativeShape(Db);let calls=0,seen;db._clientPool={run:async(tag,grpc,operation)=>{assert.equal(tag,'actor-seed');assert.equal(grpc,false);return operation({commit:async(request,options)=>{calls++;seen=options;assert.equal(Object.isFrozen(request),true);assert.equal(Object.isFrozen(request.writes[0].update.fields),true);for(const row of f.ledger.rows)f.rows.set(row.path,{data:{...row.data},updateTime:{seconds:'1001',nanos:8}});return [f.response()];}});}};
 const b=installDocumentJourneyActorBinding({db,ledger:f.ledger,assertScope:()=>true});f.setReader(db);await f.ledger.verifyAbsent();await db.request('commit',f.request(),'actor-seed',[10,14]);assert.equal(calls,1);assert.equal(seen.retry,null);assert.equal(seen.timeout,10000);await f.ledger.validate();b.close();assert.equal(Object.hasOwn(db,'createCallOptions'),false);
});
test('wrong native signature and retries/options cannot dispatch; unvalidated ledger cannot release hook',async()=>{
 for(const args of [r=>['commit',r],r=>['commit',r,'actor-seed',undefined,{retry:true}],r=>['commit',r,'actor-seed',{retryCodes:[14]}],r=>['commit',r,'actor-seed',[14,14]],r=>['commit',r,'actor-seed',[99]]]){
  const f=fixture();let calls=0;class Db{async request(){calls++;return f.response();}}const db=nativeShape(Db),b=installDocumentJourneyActorBinding({db,ledger:f.ledger,assertScope:()=>true});f.setReader(db);await f.ledger.verifyAbsent();await assert.rejects(db.request(...args(f.request())));assert.equal(calls,0);assert.throws(()=>b.close());assert.equal(Object.hasOwn(db,'request'),true);
 }
 const f=fixture();class Db{async request(name){this.createCallOptions(name,undefined);return f.response();}}const db=nativeShape(Db),b=installDocumentJourneyActorBinding({db,ledger:f.ledger,assertScope:()=>true});f.setReader(db);await f.ledger.verifyAbsent();await db.request('commit',f.request(),'actor-seed',undefined);assert.throws(()=>b.close());assert.equal(Object.hasOwn(db,'request'),true);assert.equal(b.diagnostic().restored,false);
});
test('retained requestStream and request methods compose all actor pre/post reads through guarded options',async()=>{
 const file='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src/index.js';
 const bytes=fs.readFileSync(file),source=bytes.toString();assert.equal(createHash('sha256').update(bytes).digest('hex'),INTAKE_TRANSPORT_SOURCE_PINS.index[1]);
 const a=source.indexOf('    request(methodName, request, requestTag, retryCodes) {'),b=source.indexOf('\n    /**',a),c=source.indexOf('    requestStream(methodName, bidrectional, request, requestTag) {'),d=source.indexOf('\n    }\n}',c);assert.ok(a>0&&b>a&&c>b&&d>c);
 class Deferred{constructor(){this.promise=new Promise((resolve,reject)=>{this.resolve=resolve;this.reject=reject;});}}
 const Db=new Function('logger_1','util_1','stream_1','trace_util_1','return class Db{'+source.slice(a,b)+source.slice(c,d+6)+'}')({logger(){}},{Deferred},{Transform},{ATTRIBUTE_KEY_NUM_RESPONSES:'responses'});
 const f=fixture(),db=nativeShape(Db),observed=[];let commits=0;
 class Stream extends EventEmitter{pipe(){return this;}end(){}}
 db._traceUtil={currentSpan:()=>({addEvent(){}})};db._initializeStream=async(stream,lifetime)=>{stream.once('end',()=>lifetime.resolve());return stream;};
 db._clientPool={run(tag,bidi,op){return op({batchGetDocuments(request,options){observed.push({request,options,phase:f.ledger.diagnostic().phase});return new Stream();},async commit(request,options){commits++;assert.equal(options.retry,null);for(const row of f.ledger.rows)f.rows.set(row.path,{data:{...row.data},updateTime:{seconds:'1001',nanos:8}});return [f.response()];}});}};
 const binding=installDocumentJourneyActorBinding({db,ledger:f.ledger,assertScope:()=>true});f.setReader(db);await f.ledger.verifyAbsent();await db.request('commit',f.request(),'actor-seed',[10,14]);await f.ledger.validate();assert.equal(commits,1);assert.equal(observed.length,6);assert.deepEqual(observed.map(x=>x.phase),['READING_ABSENCE','READING_ABSENCE','READING_ABSENCE','VALIDATING','VALIDATING','VALIDATING']);assert.ok(observed.every(x=>x.options.retry===null&&x.options.timeout===10000&&Object.isFrozen(x.request)));binding.close();for(const name of ['request','requestStream','createCallOptions','_retry'])assert.equal(Object.hasOwn(db,name),false);assert.equal(binding.diagnostic().openStreams,0);
});
test('actor stream retry/restart and premature close cannot earn restoration or extra requests',async()=>{
 let calls=0,retries=0;class Db{async request(){throw Error('unused');}async _retry(){retries++;throw Error('must bypass retry');}requestStream(name,bidi,request,tag){this.createCallOptions(name);return this._retry(name,tag,async()=>{calls++;throw Object.assign(Error('unavailable'),{code:14});});}}
 const f=fixture(),db=nativeShape(Db),b=installDocumentJourneyActorBinding({db,ledger:f.ledger,assertScope:()=>true});f.setReader(db);await assert.rejects(f.ledger.verifyAbsent());assert.equal(calls,1);assert.equal(retries,0);assert.throws(()=>b.close());assert.equal(Object.hasOwn(db,'requestStream'),true);
 let stream;class Bad{async request(){throw Error('unused');}requestStream(name,bidi,request,tag){this.createCallOptions(name);return this._retry(name,tag,async()=>stream=new EventEmitter());}}
 const g=fixture({read:async paths=>{const r=await bad.requestStream('batchGetDocuments',false,{database:DATABASE,documents:[DATABASE+'/documents/'+paths[0]]},'same-tag');r.emit('close');}}),bad=nativeShape(Bad),binding=installDocumentJourneyActorBinding({db:bad,ledger:g.ledger,assertScope:()=>true});await g.ledger.verifyAbsent();await assert.rejects(bad.requestStream('batchGetDocuments',false,{database:DATABASE,documents:[DATABASE+'/documents/'+g.ledger.paths[0]]},'same-tag'));assert.throws(()=>binding.close());assert.equal(binding.diagnostic().unsafe,true);
});
test('actor read grammar forbids queries, wider documents, masks and other backends before dispatch',async()=>{
 for(const mutate of [r=>r.mask={fieldPaths:['uid']},r=>r.documents.push(r.documents[0]),r=>r.documents[0]=DATABASE+'/documents/users/foreign',r=>r.database='projects/other/databases/(default)',r=>r.transaction=Buffer.from([1])]){
  let calls=0,db;class Db{async request(){throw Error('unused');}requestStream(name,bidi,request,tag){calls++;this.createCallOptions(name);return this._retry(name,tag,async()=>new EventEmitter());}}
  const f=fixture({read:async paths=>{const r={database:DATABASE,documents:[DATABASE+'/documents/'+paths[0]]};mutate(r);await db.requestStream('batchGetDocuments',false,r,'read-1');}});db=nativeShape(Db);const b=installDocumentJourneyActorBinding({db,ledger:f.ledger,assertScope:()=>true});await assert.rejects(f.ledger.verifyAbsent());assert.equal(calls,0);assert.throws(()=>b.close());
 }
});
test('a remaining open actor stream blocks both commit and restoration',async()=>{
 let db,stream;class Db{async request(){throw Error('must not dispatch');}requestStream(name,bidi,request,tag){this.createCallOptions(name);return this._retry(name,tag,async()=>stream=new EventEmitter());}}
 const f=fixture({read:async paths=>{await db.requestStream('batchGetDocuments',false,{database:DATABASE,documents:[DATABASE+'/documents/'+paths[0]]},'read-1');}});db=nativeShape(Db);const b=installDocumentJourneyActorBinding({db,ledger:f.ledger,assertScope:()=>true});await f.ledger.verifyAbsent();assert.equal(b.diagnostic().openStreams,1);await assert.rejects(db.request('commit',f.request(),'actor-seed',undefined));assert.throws(()=>b.close());assert.equal(Object.hasOwn(db,'requestStream'),true);stream.emit('end');assert.equal(b.diagnostic().openStreams,0);assert.throws(()=>b.close());assert.equal(b.diagnostic().restored,false);
});
test('scope reentry cannot substitute an operation at the one-attempt retry seam',async()=>{
 let db,retryPhase=false,attacks=0,dispatch=0;class Db{async request(){throw Error('unused');}requestStream(name,bidi,request,tag){this.createCallOptions(name);retryPhase=true;return this._retry(name,tag,async()=>{dispatch++;return new EventEmitter();});}}
 const f=fixture();db=nativeShape(Db);const b=installDocumentJourneyActorBinding({db,ledger:f.ledger,assertScope:()=>{if(retryPhase&&attacks++===0)db._retry('batchGetDocuments','actor-read-1',async()=>{dispatch++;return new EventEmitter();}).catch(()=>{});return true;}});f.setReader(db);await assert.rejects(f.ledger.verifyAbsent());assert.equal(dispatch,0);assert.throws(()=>b.close());
});
test('read clone bounds shared DAG expansion, cycles and string bytes before dispatch',async()=>{
 let dag='x';for(let i=0;i<7;i++)dag=Object.fromEntries(Array.from({length:16},(_,j)=>['k'+j,dag]));
 const cycle={};cycle.loop=cycle;
 for(const payload of [dag,cycle,'x'.repeat(32769)]){
  let db,dispatched=0;class Db{async request(){throw Error('unused');}requestStream(){dispatched++;throw Error('must not dispatch');}}
  const f=fixture({read:async()=>{await db.requestStream('batchGetDocuments',false,{database:DATABASE,documents:payload},'read-1');}});db=nativeShape(Db);const b=installDocumentJourneyActorBinding({db,ledger:f.ledger,assertScope:()=>true});await assert.rejects(f.ledger.verifyAbsent());assert.equal(dispatched,0);assert.throws(()=>b.close());
 }
});
