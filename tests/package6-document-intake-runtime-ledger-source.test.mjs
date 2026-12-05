// Built-in, injected memory checks. Synthetic receipts confer no native credit.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {isDeepStrictEqual,types} from 'node:util';
import {buildDocumentIntakeRuntimeLedgerSource} from '../tools/package6-document-intake-runtime-ledger-source.mjs';
import {exactDocumentFlowRecord} from '../tools/package6-document-flow-runtime-plan.mjs';
import {planUploadFlowExpectedRecord} from '../tools/package6-upload-flow-runtime-plan.mjs';
import {createDocumentServerClientIntakeFixture} from '../tools/package6-document-server-client-intake-fixture.mjs';
import {createDocumentServerFixture,loadDocumentHost} from './helpers/package6-document-server-fixture.mjs';
import {buildDocumentInitiationSource} from '../tools/package6-document-initiation-source.mjs';
const built=buildDocumentIntakeRuntimeLedgerSource();
const createLedger=new Function('assert','isDeepStrictEqual','types','exactDocumentFlowRecord','planUploadFlowExpectedRecord','createDocumentServerClientIntakeFixture',
  built.source.replace(/^import .*;\n/gm,'').replace(/^export /gm,'')+'\nreturn createDocumentIntakeRuntimeLedger;')
  (assert,isDeepStrictEqual,types,exactDocumentFlowRecord,planUploadFlowExpectedRecord,createDocumentServerClientIntakeFixture);
function fixture(){
  const base=createDocumentServerFixture(),Timestamp=base.options.Timestamp,startedAtMs=Date.now();
  const contract=createDocumentServerClientIntakeFixture({startedAtMs}),SERVER=Object.freeze({modelServer:true});
  const records=new Map(),versions=new Map(),reads=[],commits=[];let tick=0,readHook=null;
  const stamp=()=>{const t=Timestamp.fromMillis(startedAtMs);t.nanoseconds+=++tick;return t;};
  const snapshot=p=>{reads.push(p);readHook?.(p);return {exists:records.has(p),data:()=>records.get(p),updateTime:versions.get(p)};};
  const db={projectId:'pal-safety-hub-staging',doc:p=>({get:async()=>snapshot(p)})};
  const ledger=createLedger({startedAtMs,db,Timestamp,serverTimestamp:SERVER,isTimestamp:v=>v instanceof Timestamp,
    readTimestamp:v=>({seconds:v.seconds,nanoseconds:v.nanoseconds})});
  const seed=()=>contract.seedEntries(Timestamp).map(r=>({kind:'create',path:r.path,value:r.data,merge:false}));
  const update=()=>[{kind:'update',path:contract.manifest.applicationWritePath,
    value:{...contract.cases[1].data.payload,source:'public-guided-intake',updatedAt:SERVER},merge:false}];
  function dispatch(changes){
    const time=stamp(),receipt={commitTime:time,writes:[]};
    for(const row of changes){
      assert.equal(records.has(row.path),row.kind==='update');
      const transforms=[],out=row.kind==='update'?{...records.get(row.path)}:{};
      for(const [key,value]of Object.entries(row.value)){
        out[key]=value===SERVER?time:value;if(value===SERVER)transforms.push({field:key,kind:'serverTime',value:time});
      }
      records.set(row.path,out);versions.set(row.path,time);receipt.writes.push({path:row.path,updateTime:time,transforms});
    }commits.push(receipt);return receipt;
  }
  async function commit(rows,kind='JOURNEY',mutate=x=>x){const token=ledger.begin({kind,writes:rows});const r=dispatch(rows);await ledger.observe(token,mutate(r));return r;}
  async function seedAll(){await ledger.verifyAbsent();return commit(seed(),'INTAKE_SEED');}
  return {base,ledger,contract,SERVER,Timestamp,startedAtMs,records,versions,reads,commits,seed,update,commit,dispatch,seedAll,snapshot,readHook:fn=>readHook=fn};
}
test('derived three-record ledger preserves pins and exposes no cleanup or native authority',()=>{
  assert.equal(built.manifest.maxDocumentPaths,3);assert.equal(built.manifest.seedWrites,3);assert.equal(built.manifest.applicationWrites,1);
  for(const key of ['nativeQualified','executionReady','ownershipCredit','cleanupReady'])assert.equal(built.manifest[key],false);
  assert.doesNotMatch(built.source,/async cleanup|cleanupOwnedManifest|\.doc\([^)]*\)\.delete/);
  for(const input of Object.keys(built.manifest.inputs))assert.throws(()=>buildDocumentIntakeRuntimeLedgerSource(name=>name===input?Buffer.from('drift'):fs.readFileSync(new URL('../'+name,import.meta.url))));
});
test('three absence-checked creates and one update bind exact content transforms and nanosecond versions',async()=>{
  const f=fixture();await f.seedAll();await f.commit(f.update());await f.ledger.validate();
  const d=f.ledger.diagnostic();assert.equal(d.seedWrites,3);assert.equal(d.applicationWrites,1);assert.equal(d.trackedPaths,3);assert.equal(d.auditPaths,0);
  assert.equal(d.unsafe,false);assert.equal(d.ownershipCredit,false);f.ledger.close();assert.equal(f.ledger.diagnostic().closed,true);
});
test('preexisting record missing absence wrong seed and extra update deny before dispatch',async()=>{
  const existing=fixture();existing.records.set(existing.contract.manifest.seedPaths[2],{unowned:true});await assert.rejects(existing.ledger.verifyAbsent());assert.equal(existing.commits.length,0);
  for(const modify of [rows=>rows.reverse(),rows=>{rows[0].value.name='different';return rows;},rows=>rows.slice(0,2)]){
    const f=fixture();await f.ledger.verifyAbsent();assert.throws(()=>f.ledger.begin({kind:'INTAKE_SEED',writes:modify(f.seed())}));assert.equal(f.commits.length,0);
  }
  const missing=fixture();assert.throws(()=>missing.ledger.begin({kind:'INTAKE_SEED',writes:missing.seed()}));
  for(const mutate of [r=>r.value.name='different',r=>r.path='sensitiveIntakeVaults/not-owned',r=>r.value.updatedAt={},r=>r.kind='set']){
    const f=fixture();await f.seedAll();const rows=f.update();mutate(rows[0]);assert.throws(()=>f.ledger.begin({kind:'JOURNEY',writes:rows}));assert.equal(f.commits.length,1);
  }
  const f=fixture();await f.seedAll();await f.commit(f.update());assert.throws(()=>f.ledger.begin({kind:'JOURNEY',writes:f.update()}));
});
test('lost ack stale receipt wrong paths and changed readback cannot establish ownership',async()=>{
  for(const mutate of [r=>({...r,writes:r.writes.slice(0,2)}),r=>({...r,writes:r.writes.map((w,i)=>i?w:{...w,path:'newHireIntakes/unowned'})})]){
    const f=fixture();await f.ledger.verifyAbsent();await assert.rejects(f.commit(f.seed(),'INTAKE_SEED',mutate));assert.equal(f.ledger.diagnostic().seeded,false);
  }
  const lost=fixture();await lost.ledger.verifyAbsent();lost.ledger.begin({kind:'INTAKE_SEED',writes:lost.seed()});lost.dispatch(lost.seed());
  assert.throws(()=>lost.ledger.fail());assert.equal(lost.ledger.diagnostic().seeded,false);assert.equal(lost.commits.length,1);assert.throws(()=>lost.ledger.close());
  const stale=fixture();const old=await stale.seedAll();await assert.rejects(stale.commit(stale.update(),'JOURNEY',()=>old));assert.equal(stale.ledger.diagnostic().applicationWrites,0);
  const drift=fixture();await drift.seedAll();drift.records.get(drift.contract.manifest.seedPaths[0]).privateMarker='changed';await assert.rejects(drift.ledger.validate());
});
test('close during awaited absence/readback and out-of-window receipts are terminal',async()=>{
  const absent=fixture();absent.readHook(()=>{try{absent.ledger.close();}catch{}});await assert.rejects(absent.ledger.verifyAbsent());assert.equal(absent.commits.length,0);
  const reading=fixture();await reading.ledger.verifyAbsent();const token=reading.ledger.begin({kind:'INTAKE_SEED',writes:reading.seed()}),receipt=reading.dispatch(reading.seed());
  reading.readHook(()=>{try{reading.ledger.close();}catch{}});await assert.rejects(reading.ledger.observe(token,receipt));assert.equal(reading.ledger.diagnostic().seeded,false);
  const late=fixture();await late.ledger.verifyAbsent();await assert.rejects(late.commit(late.seed(),'INTAKE_SEED',r=>({...r,commitTime:late.Timestamp.fromMillis(late.startedAtMs+240001)})));
  const nanos=fixture();await nanos.ledger.verifyAbsent();const beyond=nanos.Timestamp.fromMillis(nanos.startedAtMs+240000);beyond.nanoseconds++;
  await assert.rejects(nanos.commit(nanos.seed(),'INTAKE_SEED',r=>({...r,commitTime:beyond})));
});
test('actual44 intake routes compose eight cases with two commits and no other collection access',async()=>{
  const f=fixture();await f.seedAll();const refs=p=>({path:p,id:p.split('/').at(-1),get:async()=>f.snapshot(p)});
  const db={projectId:'pal-safety-hub-staging',collection:name=>({doc:id=>refs(name+'/'+id)}),
    async runTransaction(callback){const writes=[];const result=await callback({get:async r=>f.snapshot(r.path),update:(r,value)=>writes.push({kind:'update',path:r.path,value,merge:false})});
      if(writes.length)await f.commit(writes);return result;}};
  f.base.enable();const routes=loadDocumentHost(buildDocumentInitiationSource())({...f.base.options,getFirestore:()=>db,FieldValue:{...f.base.options.FieldValue,serverTimestamp:()=>f.SERVER}});
  for(const row of f.contract.cases){let value,error;try{value=await routes[row.route]({data:row.data});}catch(e){error=e;}
    f.contract.assertOutcome(row.id,error?{code:'functions/'+error.code}:{data:value});}
  await f.ledger.validate();f.contract.assertFinalSnapshots([...f.records].map(([path,data])=>({path,data})),v=>v instanceof f.Timestamp);
  assert.equal(f.contract.diagnostic().complete,true);assert.equal(f.commits.length,2);assert.equal(f.ledger.diagnostic().applicationWrites,1);
  assert.deepEqual([...new Set(f.reads)].sort(),[...f.contract.manifest.seedPaths].sort());
  assert.equal(f.records.size,3);assert.equal(f.ledger.diagnostic().ownershipCredit,false);
});
