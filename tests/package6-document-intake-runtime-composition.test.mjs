// Actual current minimized routes + reviewed witness/ledger/journal, with only
// injected memory transport and IO. No SDK, listener, backend or native credit.
import test from 'node:test';
import assert from 'node:assert/strict';
import {isDeepStrictEqual,types} from 'node:util';
import {buildDocumentIntakeRuntimeLedgerSource} from '../tools/package6-document-intake-runtime-ledger-source.mjs';
import {buildDocumentIntakeRuntimeBindingSource} from '../tools/package6-document-intake-runtime-binding-source.mjs';
import {createDocumentIntakeRuntimeJournal} from '../tools/package6-document-intake-runtime-journal.mjs';
import {buildDocumentFlowWitnessSource,captureDocumentCommitRequest,captureDocumentCommitResponse,documentCommitJournalReturn} from '../tools/package6-document-flow-runtime-witness-source.mjs';
import {exactDocumentFlowRecord} from '../tools/package6-document-flow-runtime-plan.mjs';
import {planUploadFlowExpectedRecord} from '../tools/package6-upload-flow-runtime-plan.mjs';
import {createDocumentServerClientIntakeFixture} from '../tools/package6-document-server-client-intake-fixture.mjs';
import {withPayrollWitness} from './security-emulator/package6-payroll-commit-witness.mjs';
import {createDocumentServerFixture,loadDocumentHost} from './helpers/package6-document-server-fixture.mjs';
import {buildDocumentInitiationSource} from '../tools/package6-document-initiation-source.mjs';
const strip=s=>s.replace(/^import .*;\r?\n/gm,'').replace(/^export /gm,'');
const bindingBuild=buildDocumentIntakeRuntimeBindingSource(),ledgerBuild=buildDocumentIntakeRuntimeLedgerSource();
const createBinding=new Function('types','withPayrollWitness',strip(bindingBuild.bindingSource)+';return createDocumentIntakeOperationBinding;')(types,withPayrollWitness);
const createWriter=new Function(strip(bindingBuild.writerSource)+';return createDocumentIntakeJournalWriter;')();
const createLedger=new Function('assert','isDeepStrictEqual','types','exactDocumentFlowRecord','planUploadFlowExpectedRecord','createDocumentServerClientIntakeFixture',
  strip(ledgerBuild.source)+';return createDocumentIntakeRuntimeLedger;')(assert,isDeepStrictEqual,types,exactDocumentFlowRecord,planUploadFlowExpectedRecord,createDocumentServerClientIntakeFixture);
const installWitness=new Function('assert','captureDocumentCommitRequest','captureDocumentCommitResponse','documentCommitJournalReturn',
  strip(buildDocumentFlowWitnessSource().source)+';return installDocumentFlowCommitWitness;')(assert,captureDocumentCommitRequest,captureDocumentCommitResponse,documentCommitJournalReturn);
const DATABASE='projects/pal-safety-hub-staging/databases/(default)';
// An injected guard declaration for this memory model, never process.env or a
// mislabeled demo database. No native endpoint is constructed or contacted.
const env={GCLOUD_PROJECT:'pal-safety-hub-staging',GOOGLE_CLOUD_PROJECT:'pal-safety-hub-staging',
  FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',METADATA_SERVER_DETECTION:'none',PAL_APPROVED_P6_UPLOAD_FLOW:'CONTROL_ROOM_ONE_RUN'};
function fixture({loseCommit=0}={}){
  const base=createDocumentServerFixture(),Timestamp=base.options.Timestamp,startedAtMs=Date.now();
  const contract=createDocumentServerClientIntakeFixture({startedAtMs}),SERVER=Object.freeze({modelServerTime:true});
  const records=new Map(),versions=new Map(),reads=[],events=[],lines=[];let commits=0,tick=0,closes=0;
  const stamp=()=>{const t=Timestamp.fromMillis(startedAtMs);t.nanoseconds+=++tick;return t;};
  const proto=t=>({seconds:String(t.seconds),nanos:t.nanoseconds});
  const fromProto=p=>{const t=Timestamp.fromMillis(Number(p.seconds??0)*1000);t.nanoseconds=p.nanos??0;return t;};
  const encode=v=>v instanceof Timestamp?{timestampValue:proto(v)}:v===null?{nullValue:'NULL_VALUE'}:
    typeof v==='string'?{stringValue:v}:typeof v==='number'?{integerValue:v}:typeof v==='boolean'?{booleanValue:v}:
    Array.isArray(v)?{arrayValue:{values:v.map(encode)}}:{mapValue:{fields:Object.fromEntries(Object.entries(v).map(([k,x])=>[k,encode(x)]))}};
  const decode=v=>'timestampValue'in v?fromProto(v.timestampValue):'nullValue'in v?null:'stringValue'in v?v.stringValue:
    'integerValue'in v?v.integerValue:'booleanValue'in v?v.booleanValue:'arrayValue'in v?v.arrayValue.values.map(decode):
    Object.fromEntries(Object.entries(v.mapValue.fields).map(([k,x])=>[k,decode(x)]));
  const snapshot=p=>{reads.push(p);return{exists:records.has(p),data:()=>records.get(p),updateTime:versions.get(p)};};
  const request=rows=>({database:DATABASE,writes:rows.map(row=>{
    const fields={},transforms=[];for(const [key,value]of Object.entries(row.value)){
      if(value===SERVER)transforms.push({fieldPath:key,setToServerValue:'REQUEST_TIME'});else fields[key]=encode(value);
    }
    return {update:{name:DATABASE+'/documents/'+row.path,fields},currentDocument:{exists:row.kind!=='create'},
      ...(row.kind==='update'?{updateMask:{fieldPaths:Object.keys(fields)}}:{}),...(transforms.length?{updateTransforms:transforms}:{})};
  })});
  let binding;
  class MemoryDb{
    constructor(){this.projectId='pal-safety-hub-staging';}
    doc(path){return{path,id:path.split('/').at(-1),get:async()=>snapshot(path)};}
    collection(name){return{doc:id=>this.doc(name+'/'+id)};}
    async request(method,req){
      assert.equal(method,'commit');assert.equal(events.at(-1),'fsync');events.push('memory-commit');commits++;
      const time=stamp(),writeResults=[];
      for(const row of req.writes){
        const path=row.update.name.slice((DATABASE+'/documents/').length);
        assert.equal(records.has(path),row.currentDocument.exists);
        const value=row.updateMask?{...records.get(path)}:{};
        for(const [key,field]of Object.entries(row.update.fields))value[key]=decode(field);
        const transformResults=[];for(const t of row.updateTransforms??[]){value[t.fieldPath]=time;transformResults.push({timestampValue:proto(time)});}
        records.set(path,value);versions.set(path,time);writeResults.push({updateTime:proto(time),transformResults});
      }
      if(commits===loseCommit)throw Error('SYNTHETIC_UNCERTAIN_ACK');
      return{commitTime:proto(time),writeResults};
    }
    async runTransaction(callback){
      const rows=[];const result=await callback({get:async ref=>snapshot(ref.path),update:(ref,value)=>rows.push({kind:'update',path:ref.path,value,merge:false})});
      // This memory transaction has no native rollback. Expected-denial drain
      // remains a separate missing native host contract, not proved here.
      assert.equal(rows.length,1);
      return binding.run({kind:'JOURNEY',writes:rows,action:async()=>{await this.request('commit',request(rows));return result;}});
    }
  }
  const db=new MemoryDb(),writer=createWriter({file:bindingBuild.manifest.file,io:{
    openSync(file,flag,mode){assert.equal(file,bindingBuild.manifest.file);assert.equal(flag,'wx');assert.equal(mode,0o600);return 17;},
    writeSync(fd,bytes){assert.equal(fd,17);lines.push(bytes.toString());events.push('write');return bytes.length;},
    fsyncSync(fd){assert.equal(fd,17);events.push('fsync');},closeSync(fd){assert.equal(fd,17);closes++;}
  }}),journal=createDocumentIntakeRuntimeJournal({startedAtMs,writer});
  const ledger=createLedger({startedAtMs,db,Timestamp,serverTimestamp:SERVER,isTimestamp:v=>v instanceof Timestamp,readTimestamp:v=>({seconds:v.seconds,nanoseconds:v.nanoseconds})});
  binding=createBinding({ledger,journal});
  const witness=installWitness(db,{env,allowed:p=>contract.manifest.seedPaths.includes(p),fromProto,journal:binding.journalPorts});
  binding.attachWitness(witness);base.enable();
  const routes=loadDocumentHost(buildDocumentInitiationSource())({...base.options,getFirestore:()=>db,FieldValue:{...base.options.FieldValue,serverTimestamp:()=>SERVER}});
  async function seed(){await ledger.verifyAbsent();const rows=contract.seedEntries(Timestamp).map(r=>({kind:'create',path:r.path,value:r.data,merge:false}));
    await binding.run({kind:'INTAKE_SEED',writes:rows,action:()=>db.request('commit',request(rows))});}
  async function invoke(row){try{return{data:await routes[row.route]({data:row.data})};}catch(error){return{code:'functions/'+error.code};}}
  return{contract,Timestamp,records,versions,reads,events,lines,journal,ledger,binding,witness,seed,invoke,commits:()=>commits,closes:()=>closes};
}

test('actual eight-case route fixture composes seed/update witness journal and exact final ledger',async()=>{
  const f=fixture();await f.seed();
  for(const row of f.contract.cases)f.contract.assertOutcome(row.id,await f.invoke(row));
  await f.ledger.validate();f.contract.assertFinalSnapshots([...f.records].map(([path,data])=>({path,data})),v=>v instanceof f.Timestamp);
  assert.equal(f.contract.diagnostic().complete,true);assert.equal(f.commits(),2);assert.equal(f.binding.diagnostic().completed,2);
  assert.equal(f.ledger.diagnostic().seedWrites,3);assert.equal(f.ledger.diagnostic().applicationWrites,1);
  assert.deepEqual([...new Set(f.reads)].sort(),[...f.contract.manifest.seedPaths].sort());
  assert.deepEqual(f.lines.map(line=>JSON.parse(line).kind??'HEADER'),['HEADER','PLANNED_INTAKE_COMMIT','OBSERVED_INTAKE_COMMIT','PLANNED_INTAKE_COMMIT','OBSERVED_INTAKE_COMMIT']);
  for(const marker of ['synthetic-client-server-capability','SYNTHETIC_PRIVATE','payroll'])assert.equal(f.lines.join('').includes(marker),false);
  assert.equal(f.ledger.diagnostic().ownershipCredit,false);assert.equal(f.binding.diagnostic().nativeQualified,false);
  f.binding.close();f.witness.cancel();f.ledger.close();f.journal.close();assert.equal(f.closes(),1);
});

test('actual update committed with lost acknowledgement cannot claim success or dispatch a resend',async()=>{
  const f=fixture({loseCommit:2});await f.seed();
  const row=f.contract.cases[1],first=await f.invoke(row);assert.equal(first.code,'functions/unavailable');
  assert.equal(f.commits(),2);assert.equal(f.binding.diagnostic().completed,1);assert.equal(f.ledger.diagnostic().applicationWrites,0);
  assert.equal(f.ledger.diagnostic().unsafe,true);assert.equal(f.journal.diagnostic().pending,true);
  assert.equal(f.records.get(f.contract.manifest.applicationWritePath).name,row.data.payload.name);
  const lines=f.lines.length;assert.equal((await f.invoke(row)).code,'functions/unavailable');assert.equal(f.commits(),2);assert.equal(f.lines.length,lines);
  assert.equal(f.lines.length,4,'no observation row for uncertain second commit');
  for(const close of [()=>f.binding.close(),()=>f.witness.cancel(),()=>f.ledger.close(),()=>f.journal.close()])try{close();}catch{}
  assert.equal(f.closes(),1);assert.equal(f.binding.diagnostic().cleanupReady,false);
});
