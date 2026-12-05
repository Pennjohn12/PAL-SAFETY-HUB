// Dependency-free descriptor/fake RPC/fake fsync checks. Not SDK execution,
// wire formats, real commit/version/content ownership or journal durability.
import test from 'node:test';
import assert from 'node:assert/strict';
import {captureDocumentCommitRequest as capture, captureDocumentCommitResponse, documentCommitJournalReturn,
  buildDocumentFlowWitnessSource} from '../tools/package6-document-flow-runtime-witness-source.mjs';
import {prepareDocumentFlowJourneyPlan} from '../tools/package6-document-flow-runtime-plan.mjs';
import {createDocumentFlowJourneyJournal} from '../tools/package6-document-flow-runtime-journal.mjs';

const database='projects/pal-safety-hub-staging/databases/(default)';
const environment=()=>({GCLOUD_PROJECT:'pal-safety-hub-staging',GOOGLE_CLOUD_PROJECT:'pal-safety-hub-staging',
  FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',METADATA_SERVER_DETECTION:'none',PAL_APPROVED_P6_UPLOAD_FLOW:'CONTROL_ROOM_ONE_RUN'});
function load(){const built=buildDocumentFlowWitnessSource();
  const source=built.source.replace("import assert from 'node:assert/strict';",'').replace(/^export /gm,'');
  return {built,install:new Function('assert','captureDocumentCommitRequest','captureDocumentCommitResponse','documentCommitJournalReturn',
    source+'\nreturn installDocumentFlowCommitWitness;')(assert,capture,captureDocumentCommitResponse,documentCommitJournalReturn),
    withWitness:new Function('assert',source+'\nreturn withPayrollWitness;')(assert)};
}
function request(path='newHireIntakes/synthetic') {return {database,writes:[{update:{name:database+'/documents/'+path,fields:{
  privateValue:{stringValue:'SYNTHETIC_PRIVATE_NOT_FOR_OUTPUT'},version:{integerValue:1},
  timestamp:{timestampValue:{seconds:'1000'}},nested:{mapValue:{fields:{ok:{booleanValue:true},none:{nullValue:'NULL_VALUE'},list:{arrayValue:{values:[{mapValue:{}},{doubleValue:-0}]}}}}}
}},currentDocument:{exists:false},updateTransforms:[{fieldPath:'createdAt',setToServerValue:'REQUEST_TIME'}]}]};}
function fixture({before,after,fromProto,dispatch,journalBefore,journalAfter}={}) {
  const req=request(),res={commitTime:{seconds:'1000',nanos:1},writeResults:[{updateTime:{seconds:'1000',nanos:2},transformResults:[{timestampValue:{seconds:'1000',nanos:1}}]}]};
  const events=[], token=Object.freeze({});let calls=0;
  class Db {constructor(){this.projectId='pal-safety-hub-staging';}async request(...args){calls++;events.push('dispatch');if(dispatch)return dispatch(...args);return res;}}
  const ports={env:environment(),allowed:path=>path==='newHireIntakes/synthetic',fromProto:fromProto??(value=>({seconds:value.seconds,nanos:value.nanos??0})),
    journal:{before(input){events.push('before');before?.(input);return journalBefore ? journalBefore(input) : token;},after(received,sha){assert.equal(received,token);assert.match(sha,/^[a-f0-9]{64}$/);events.push('after');after?.();return journalAfter?.();}}};
  const db=new Db(),{install,built}=load(),observer=install(db,ports);
  return {req,res,db,ports,observer,built,events,calls:()=>calls};
}

test('full descriptor digest includes exact fields order presence types and root transaction bytes',()=>{
  const base=request(),sha=capture(base).sha256;
  assert.equal(capture(base).writeCount,1);assert.equal(capture(base).transaction,false);
  assert.deepEqual(capture(base).paths,['newHireIntakes/synthetic']);
  assert.equal(Object.isFrozen(capture(base).paths),true);
  for(const mutate of [r=>r.writes[0].update.fields.privateValue.stringValue+='changed',r=>r.writes[0].currentDocument.exists=true,
    r=>r.transaction=Buffer.from([1,2]),r=>r.writes[0].update.fields.timestamp.timestampValue.nanos=0,
    r=>r.writes[0].update.fields.nested.mapValue.fields.list.arrayValue.values[1].doubleValue=0,
    r=>{r.writes[0].update.fields={...r.writes[0].update.fields,extra:{stringValue:'extra'}};}]){
    const r=request();mutate(r);assert.notEqual(capture(r).sha256,sha);
  }
  const r=request();r.transaction=Buffer.from([1,2]);const a=capture(r).sha256;
  r.transaction[1]=3;assert.notEqual(capture(r).sha256,a);
  r.transaction=new Uint8Array([1,2]);assert.notEqual(capture(r).sha256,a,'builtin container distinction is not normalized away');
  const projected=JSON.stringify(capture(r));assert.equal(projected.includes('SYNTHETIC_PRIVATE'),false);
  assert.equal(projected.includes('0102'),false);
});

test('known literal Timestamp omissions and mask-only field deletion are represented without document deletion',()=>{
  for(const timestampValue of [{},{seconds:'0'},{nanos:0},{seconds:'-62135596800',nanos:999999999},{seconds:'253402300799'}]){
    const r=request();r.writes[0].update.fields.timestamp={timestampValue};assert.match(capture(r).sha256,/^[a-f0-9]{64}$/);
  }
  const r=request();r.writes[0].updateMask={fieldPaths:['scanQueueError']};delete r.writes[0].update.fields.scanQueueError;
  assert.equal(capture(r).writeCount,1);
  assert.throws(()=>capture({database,writes:[{delete:database+'/documents/newHireIntakes/synthetic'}]}));
  for(const mutate of [r=>r.writes[0].update.fields.timestamp.timestampValue.seconds=1000,
    r=>r.writes[0].update.fields.timestamp.timestampValue.seconds='253402300800',
    r=>r.writes[0].update.fields.timestamp.timestampValue.nanos=1000000000,
    r=>r.writes[0].update.fields.privateValue={bytesValue:Buffer.from([1])},
    r=>r.writes[0].updateTransforms=[{fieldPath:'count',increment:{integerValue:1}}],
    r=>r.writes[0].currentDocument={updateTime:{seconds:'1000'}}]){
    const r=request();mutate(r);assert.throws(()=>capture(r));
  }
});

test('accessor proxy exotic cycle sparse symbol and bounded-byte failures call no input code',()=>{
  let touches=0;const bad=[];
  const getter=request();Object.defineProperty(getter.writes[0].update.fields.privateValue,'stringValue',{get(){touches++;return 'private';},enumerable:true});bad.push(getter);
  bad.push(new Proxy(request(),{ownKeys(){touches++;return [];}}));
  const cycle=request();cycle.writes[0].update.fields.loop=cycle;bad.push(cycle);
  const sparse=request();sparse.writes=Array(1);bad.push(sparse);
  const symbol=request();symbol[Symbol('private')]=1;bad.push(symbol);
  const exotic=request();exotic.writes[0].update.fields.privateValue=Object.create({stringValue:'private'});bad.push(exotic);
  const toJSON=request();toJSON.toJSON=()=>{touches++;return {};};bad.push(toJSON);
  for(const bytes of [new Uint16Array([1]),Buffer.alloc(0),Buffer.alloc(65537),new Uint8Array(new SharedArrayBuffer(2)),
    new Uint8Array(new ArrayBuffer(2,{maxByteLength:4}))]){const r=request();r.transaction=bytes;bad.push(r);}
  const added=request();added.transaction=Buffer.from([1]);Object.defineProperty(added.transaction,'secret',{get(){touches++;return 1;}});bad.push(added);
  for(const r of bad)assert.throws(()=>capture(r),/CAPTURE_DENIED/);
  assert.equal(touches,0);
  const tooLong=request();tooLong.writes[0].update.fields.privateValue.stringValue='a'.repeat(32769);assert.throws(()=>capture(tooLong));
  assert.throws(()=>capture({...request(),extra:'unknown root'}));
});

test('derived witness journals before fake dispatch and returns exact original response and validated receipt',async()=>{
  const f=fixture();f.req.transaction=Buffer.from([4,5]);f.observer.begin();
  assert.equal(await f.db.request('commit',f.req),f.res);assert.deepEqual(f.events,['before','dispatch','after']);
  const receipt=f.observer.take();assert.equal(receipt.writes[0].path,'newHireIntakes/synthetic');
  assert.deepEqual(receipt.writes[0].updateTime,{seconds:'1000',nanos:2});
  assert.equal(f.observer.diagnostic().association.transaction,true);assert.equal(f.observer.diagnostic().unsafe,false);f.observer.cancel();
  for(const key of ['executionReady','nativeQualified','ownershipCredit','cleanupReady'])assert.equal(f.built.manifest[key],false);
});

test('journal mutation of payload or transaction after prewrite refuses dispatch and leaves a sticky scope',async()=>{
  for(const mutate of [f=>f.req.writes[0].update.fields.privateValue.stringValue='changed',f=>f.req.transaction[0]=9]){
    let f;f=fixture({before(){mutate(f);}});f.req.transaction=Buffer.from([1,2]);f.observer.begin();
    await assert.rejects(f.db.request('commit',f.req));assert.equal(f.calls(),0);assert.equal(f.events.includes('after'),false);
    assert.throws(()=>f.observer.take());f.observer.cancel();assert.throws(()=>f.observer.begin());
    assert.equal(f.observer.diagnostic().unsafe,true);
  }
});

test('prewrite failure and caught callback reentry refuse RPC without a fabricated receipt',async()=>{
  for(const mode of ['throw','reentry']){
    let f;f=fixture({before(){if(mode==='throw')throw Error('SYNTHETIC_PRIVATE_ERROR');try{f.observer.begin();}catch{}}});
    f.observer.begin();await assert.rejects(f.db.request('commit',f.req));
    assert.equal(f.calls(),0);assert.throws(()=>f.observer.take());assert.equal(f.observer.diagnostic().unsafe,true);
  }
});

test('lost acknowledgement preserves original primary failure and never journals completion or resends',async()=>{
  const error=Error('SYNTHETIC_PRIVATE_PROVIDER_ERROR'),f=fixture({dispatch(){throw error;}});f.observer.begin();
  await assert.rejects(f.db.request('commit',f.req),actual=>actual===error);
  assert.deepEqual(f.events,['before','dispatch']);assert.throws(()=>f.observer.take());f.observer.cancel();assert.throws(()=>f.observer.begin());
  assert.equal(JSON.stringify(f.observer.diagnostic()).includes(error.message),false);assert.equal(f.calls(),1);
});

test('existing action wrapper preserves callback result and primary rejection separately from cancellation failure',async()=>{
  const {withWitness}=load(),f=fixture(),marker=Object.freeze({syntheticActionResult:true}),notes=[];
  const observed=await withWitness(f.observer,async()=>{await f.db.request('commit',f.req);return marker;},row=>notes.push(row));
  assert.equal(observed.result,marker);assert.equal(observed.receipt.writes.length,1);assert.equal(notes.length,0);
  const primary=Error('SYNTHETIC_PRIVATE_PRIMARY'),closure=Error('SYNTHETIC_PRIVATE_CLOSURE'),failed=fixture({dispatch(){throw primary;}});
  const wrapper={begin:()=>failed.observer.begin(),take:()=>failed.observer.take(),cancel(){failed.observer.cancel();throw closure;}};
  await assert.rejects(withWitness(wrapper,()=>failed.db.request('commit',failed.req),row=>notes.push(row)),actual=>actual===primary);
  assert.deepEqual(notes.map(row=>row.phase),['ACTION','CANCEL']);assert.equal(JSON.stringify(notes).includes('SYNTHETIC_PRIVATE'),false);
});

test('journal hooks must complete synchronously with the actual token/void contract; ordinary Promise rejections are observed',async()=>{
  for(const journalBefore of [async()=>Object.freeze({}),()=>Promise.reject(Error('SYNTHETIC_PRIVATE_REJECTION')),()=>({}),()=>true]){
    const f=fixture({journalBefore});f.observer.begin();await assert.rejects(f.db.request('commit',f.req));
    assert.equal(f.calls(),0);assert.throws(()=>f.observer.take());assert.equal(f.observer.diagnostic().unsafe,true);
    assert.equal(f.observer.diagnostic().phase,'JOURNAL_BEFORE');
  }
  for(const journalAfter of [async()=>undefined,()=>Promise.reject(Error('SYNTHETIC_PRIVATE_REJECTION')),()=>true]){
    const f=fixture({journalAfter});f.observer.begin();await assert.rejects(f.db.request('commit',f.req));
    assert.equal(f.calls(),1);assert.throws(()=>f.observer.take());assert.equal(f.observer.diagnostic().unsafe,true);
    assert.equal(f.observer.diagnostic().phase,'JOURNAL_AFTER');
  }
  let release;const held=new Promise(done=>{release=done;}),f=fixture({journalBefore:async()=>{await held;return Object.freeze({});}});
  f.observer.begin();await assert.rejects(f.db.request('commit',f.req));assert.equal(f.calls(),0);release();await held;await Promise.resolve();assert.equal(f.calls(),0);
  let touches=0;const thenable=Object.freeze({get then(){touches++;return ()=>{};}});
  assert.throws(()=>documentCommitJournalReturn(thenable,'before'));assert.throws(()=>documentCommitJournalReturn(thenable,'after'));
  const exotic=Promise.resolve();Object.defineProperty(exotic,'constructor',{get(){touches++;return Promise;}});
  assert.throws(()=>documentCommitJournalReturn(exotic,'after'));assert.equal(touches,0);
  await Promise.resolve(); // rejection handlers above, never an input thenable
});

test('missing versions malformed response and post-validation response mutations cannot publish success',async()=>{
  for(const phase of ['missingTime','missingVersion','wrongCount','afterMutation','codecMutation']){
    let f;f=fixture({after(){if(phase==='afterMutation')f.res.writeResults[0].updateTime.nanos++;},
      fromProto(value){if(phase==='codecMutation')f.res.commitTime.nanos++;return {seconds:value.seconds,nanos:value.nanos};}});
    if(phase==='missingTime')delete f.res.commitTime;
    if(phase==='missingVersion')delete f.res.writeResults[0].updateTime;
    if(phase==='wrongCount')f.res.writeResults=[];
    f.observer.begin();await assert.rejects(f.db.request('commit',f.req));assert.equal(f.calls(),1);assert.throws(()=>f.observer.take());
    assert.equal(f.observer.diagnostic().unsafe,true);
    if(phase!=='afterMutation')assert.equal(f.events.includes('after'),false);
  }
});

test('second writing dispatch in one scope is refused before another journal record or RPC',async()=>{
  const f=fixture();f.observer.begin();await f.db.request('commit',f.req);
  await assert.rejects(f.db.request('commit',f.req));assert.equal(f.calls(),1);assert.deepEqual(f.events,['before','dispatch','after']);assert.throws(()=>f.observer.take());
});

test('unexpected commit outside a scope and late completion after caught cancellation cannot escape admission',async()=>{
  {const f=fixture();await assert.rejects(f.db.request('commit',f.req));assert.equal(f.calls(),0);assert.throws(()=>f.observer.begin());}
  {let resolve;const f=fixture({dispatch(){return new Promise(done=>{resolve=done;});}});f.observer.begin();
    const pending=f.db.request('commit',f.req);assert.throws(()=>f.observer.cancel());resolve(f.res);
    await assert.rejects(pending);assert.throws(()=>f.observer.take());assert.throws(()=>f.observer.begin());
    assert.equal(f.calls(),1);assert.equal(f.events.includes('after'),false);}
});

test('zero-write transaction response gives no journal admission or ownership receipt',async()=>{
  const f=fixture();f.req.writes=[];f.req.transaction=new Uint8Array([7,8]);delete f.res.commitTime;f.res.writeResults=[];
  f.observer.begin();assert.equal(await f.db.request('commit',f.req),f.res);assert.equal(f.observer.take(),null);
  assert.deepEqual(f.events,['dispatch']);assert.equal(f.observer.diagnostic().association.requestWrites,0);f.observer.cancel();
});

test('actual canonical journey journal admits dynamic native-shaped IDs before fake RPC, with fixed metadata only',async()=>{
  const plan=prepareDocumentFlowJourneyPlan({owner:'p6document-'+'a'.repeat(32),sourceBucket:'synthetic-source-bucket',scanBucket:'synthetic-scan-bucket'});
  const rows=[],events=[];const journal=createDocumentFlowJourneyJournal(plan,{openSync(){return 17;},writeSync(fd,bytes){rows.push(bytes.toString());return bytes.length;},fsyncSync(){events.push('fsync');},closeSync(){events.push('close');}});
  let calls=0;const grantPath='publicIntakeUploadAuthorizations/synthetic-native-allocated-id',req=request(grantPath);
  class Db{constructor(){this.projectId='pal-safety-hub-staging';}async request(){calls++;assert.equal(events.at(-1),'fsync');return {commitTime:{seconds:'1000'},writeResults:[{updateTime:{seconds:'1000'},transformResults:[{timestampValue:{seconds:'1000'}}]}]};}}
  const db=new Db(),observer=load().install(db,{env:environment(),allowed:p=>p===grantPath,fromProto:v=>({seconds:v.seconds,nanoseconds:v.nanos??0}),journal});
  observer.begin();await db.request('commit',req);assert.equal(observer.take().writes[0].path,grantPath);observer.cancel();
  assert.equal(journal.diagnostic().plannedWrites,1);assert.equal(journal.diagnostic().plannedDocumentPaths,1);assert.equal(journal.diagnostic().pending,0);
  assert.equal(rows.length,3);assert.equal(calls,1);assert.equal(rows.join('').includes('SYNTHETIC_PRIVATE'),false);
  assert.equal(rows.join('').includes('transaction'),false);journal.close();assert.equal(events.at(-1),'close');
});

test('source drift and malformed native-shaped context are denied without invoking SDKs or codecs',async()=>{
  assert.throws(()=>buildDocumentFlowWitnessSource(()=>Buffer.from('wrong source')));
  const f=fixture();f.req.database='projects/another/databases/(default)';f.observer.begin();await assert.rejects(f.db.request('commit',f.req));assert.equal(f.calls(),0);
  let touches=0;assert.throws(()=>captureDocumentCommitResponse({get private(){touches++;return 1;}}));assert.equal(touches,0);
});
