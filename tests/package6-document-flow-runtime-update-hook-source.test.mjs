// Offline composition of the actual reviewed witness, journal and ledger.
// The DB, protobuf response, Timestamp and fsync ports are synthetic models.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual,types} from 'node:util';
const root=process.env.PAL_REPO_ROOT; assert.ok(root, 'PAL_REPO_ROOT must identify reviewed MAIN');
const load=name=>import(pathToFileURL(path.join(root,name)));
const {prepareDocumentFlowJourneyPlan,requireDocumentFlowJourneyPlan,exactDocumentFlowRecord}=await load('tools/package6-document-flow-runtime-plan.mjs');
const {createDocumentFlowJourneyJournal}=await load('tools/package6-document-flow-runtime-journal.mjs');
const {planUploadFlowExpectedRecord}=await load('tools/package6-upload-flow-runtime-plan.mjs');
const {buildDocumentFlowLedgerAdaptationSource}=await load('tools/package6-document-flow-runtime-ledger-adaptation.mjs');
const {buildDocumentFlowWitnessSource,captureDocumentCommitRequest,captureDocumentCommitResponse,documentCommitJournalReturn}=await load('tools/package6-document-flow-runtime-witness-source.mjs');
const {withPayrollWitness}=await load('tests/security-emulator/package6-payroll-commit-witness.mjs');
const {createDocumentFlowOperationBinding:createBinding}=await load('tools/package6-document-flow-runtime-operation-binding.mjs');
const ledgerSource=buildDocumentFlowLedgerAdaptationSource().source;
const createLedger=new Function('assert','isDeepStrictEqual','types','requireDocumentFlowJourneyPlan','exactDocumentFlowRecord','planUploadFlowExpectedRecord',
  ledgerSource.replace(/^import .*;\r?\n/gm,'').replace(/^export /gm,'')+';return createDocumentFlowRuntimeLedger;')
  (assert,isDeepStrictEqual,types,requireDocumentFlowJourneyPlan,exactDocumentFlowRecord,planUploadFlowExpectedRecord);
const witnessBuild=buildDocumentFlowWitnessSource();
const install=new Function('assert','captureDocumentCommitRequest','captureDocumentCommitResponse','documentCommitJournalReturn',
  witnessBuild.source.replace("import assert from 'node:assert/strict';",'').replace(/^export /gm,'')+';return installDocumentFlowCommitWitness;')
  (assert,captureDocumentCommitRequest,captureDocumentCommitResponse,documentCommitJournalReturn);
const hash=v=>createHash('sha256').update(v).digest('hex');
class Stamp{constructor(seconds,nanoseconds=0){this.seconds=seconds;this.nanoseconds=nanoseconds;}}
const SERVER=Object.freeze({modelServerTimestamp:true}),DEL=Object.freeze({modelDelete:true});
const database='projects/pal-safety-hub-staging/databases/(default)';
const env={GCLOUD_PROJECT:'pal-safety-hub-staging',GOOGLE_CLOUD_PROJECT:'pal-safety-hub-staging',FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',
  METADATA_SERVER_DETECTION:'none',PAL_APPROVED_P6_UPLOAD_FLOW:'CONTROL_ROOM_ONE_RUN'}; // injected declaration only, no process.env credentials
const proto=stamp=>({seconds:String(stamp.seconds),nanos:stamp.nanoseconds});
const fromProto=value=>new Stamp(Number(value.seconds??0),value.nanos??0);

async function baseFixture({throwRpc,mutateResponse,holdRpc,cancelError,takeChange,diagnosticChange,onJournalWrite,onRead,seedLedger=true}={}){
  const plan=prepareDocumentFlowJourneyPlan({owner:'p6document-'+'a'.repeat(32),sourceBucket:'synthetic-source-bucket',scanBucket:'synthetic-scan-bucket'});
  const rows=new Map(),versions=new Map(),lines=[],events=[];let rpcs=0,revision=1,armed=false;
  let currentBinding;
  let currentDiagnosticChange=diagnosticChange;
  const journal=createDocumentFlowJourneyJournal(plan,{
    openSync(){return 9;},writeSync(fd,bytes){assert.equal(fd,9);lines.push(bytes.toString());onJournalWrite?.(currentBinding);events.push('journal-write');return bytes.length;},
    fsyncSync(){events.push('fsync');},closeSync(){}
  });
  const fromValue=value=>{
    if('stringValue'in value)return value.stringValue;if('integerValue'in value)return value.integerValue;if('booleanValue'in value)return value.booleanValue;
    if('nullValue'in value)return null;if('timestampValue'in value)return fromProto(value.timestampValue);throw Error('UNSUPPORTED_MODEL_VALUE');
  };
  class Db{
    constructor(){this.projectId=plan.project;}
    doc(p){return {get:async()=>{onRead?.(currentBinding);return {exists:rows.has(p),data:()=>rows.get(p),updateTime:versions.get(p)};}};}
    async request(method,request){
      assert.equal(method,'commit');rpcs++;events.push('rpc');const stamp=new Stamp(1000,++revision),writeResults=[];
      for(const w of request.writes){
        const p=w.update.name.slice((database+'/documents/').length);
        if(w.currentDocument?.exists===false)assert.equal(rows.has(p),false);
        if(w.currentDocument?.exists===true)assert.equal(rows.has(p),true);
        const out=w.updateMask?{...(rows.get(p)??{})}:{};
        for(const field of w.updateMask?.fieldPaths??[])if(!Object.hasOwn(w.update.fields,field))delete out[field];
        for(const [field,value]of Object.entries(w.update.fields))out[field]=fromValue(value);
        const transforms=[];for(const field of w.updateTransforms??[]){out[field.fieldPath]=stamp;transforms.push({timestampValue:proto(stamp)});}
        rows.set(p,out);versions.set(p,stamp);writeResults.push({updateTime:proto(stamp),transformResults:transforms});
      }
      if(armed&&holdRpc)await holdRpc;
      if(armed&&throwRpc)throw throwRpc;
      const response=request.writes.length?{commitTime:proto(stamp),writeResults}:{writeResults:[]};
      return armed&&mutateResponse?mutateResponse(response):response;
    }
  }
  const db=new Db(),ledger=createLedger({plan,db,isTimestamp:v=>v instanceof Stamp,readTimestamp:v=>({seconds:v.seconds,nanoseconds:v.nanoseconds}),
    isServerTimestamp:v=>v===SERVER,isDelete:v=>v===DEL,earliestMillis:0});
  // Separate synthetic intake setup, not counted as an application operation or
  // native seed qualification. No witness/journal success is invented here.
  const seed={synthetic:true},seedTime=new Stamp(1000,1);
  if(seedLedger){
    const seedToken=ledger.begin({kind:'INTAKE_SEED',writes:[{kind:'create',path:plan.intakePath,value:seed,merge:false}]});
    rows.set(plan.intakePath,seed);versions.set(plan.intakePath,seedTime);
    await ledger.observe(seedToken,{commitTime:seedTime,writes:[{path:plan.intakePath,updateTime:seedTime,transforms:[]}]});
  }
  const binding=createBinding({ledger,journal});currentBinding=binding;
  const witness=install(db,{env,allowed:p=>[plan.intakePath,plan.vaultPath,'publicIntakeUploadAuthorizations/grant-one','sensitiveDownloadApprovals/approval-one'].includes(p),
    fromProto,journal:binding.journalPorts});
  const wrapped=Object.freeze({begin:()=>witness.begin(),take:()=>{const result=witness.take();return takeChange?takeChange(result):result;},
    cancel:()=>{witness.cancel();if(cancelError)throw cancelError;},diagnostic:()=>currentDiagnosticChange?currentDiagnosticChange(witness.diagnostic(),binding):witness.diagnostic()});
  binding.attachWitness(wrapped);
  const request=changes=>({database,writes:changes.map(({kind,path:p,value,merge})=>{
    const fields={},transforms=[];for(const [key,item]of Object.entries(value)){
      if(item===SERVER)transforms.push({fieldPath:key,setToServerValue:'REQUEST_TIME'});
      else if(item!==DEL)fields[key]=typeof item==='string'?{stringValue:item}:typeof item==='number'?{integerValue:item}:typeof item==='boolean'?{booleanValue:item}:item===null?{nullValue:'NULL_VALUE'}:{timestampValue:proto(item)};
    }
    return {update:{name:database+'/documents/'+p,fields},...(kind==='create'?{currentDocument:{exists:false}}:kind==='update'?{currentDocument:{exists:true}}:{}),
      ...((kind==='update'||merge)?{updateMask:{fieldPaths:Object.keys(value).filter(key=>value[key]!==SERVER)}}:{}),...(transforms.length?{updateTransforms:transforms}:{})};
  })});
  const row=(p=plan.intakePath,value={marker:'intent',changedAt:SERVER},kind='update')=>({kind,path:p,value,merge:false});
  const marker=Object.freeze({nativeActionResult:true});
  const run=async(changes=[row()],action)=>binding.run({kind:changes.length?'JOURNEY':'EMPTY_COMMIT',writes:changes,action:action??(async()=>{await db.request('commit',request(changes));return marker;})});
  return {plan,db,ledger,journal,binding,witness,rows,versions,lines,events,row,run,request,marker,rpcs:()=>rpcs,setDiagnostic:fn=>currentDiagnosticChange=fn,arm:()=>{armed=true;}};
}

import {installDocumentFlowOwnedUpdateHook,DOCUMENT_UPDATE_SOURCE_PINS} from '../tools/package6-document-flow-runtime-update-hook-source.mjs';
async function fixture(options={}){
  const x=await baseFixture(options),approval='sensitiveDownloadApprovals/approval-one';
  await x.run([x.row(approval,{state:'approved',requestedAt:SERVER},'create')]);x.arm();
  const calls={update:0,convert:0},converter={toFirestore(data){calls.convert++;return data;}},result=Object.freeze({nativeWriteResult:true});
  class Ref{
    constructor(){this._firestore=x.db;this._converter=converter;this._path={relativeName:approval};}
    get path(){options.onPath?.(x);return this._path.relativeName;}
    update(data){assert.equal(this,x.reference);calls.update++;x.nativeArgument=data;options.onUpdate?.(x);
      return x.db.request('commit',x.request([x.row(this._path.relativeName,data,'update')])).then(()=>result);}
  }
  x.reference=new Ref();x.calls=calls;x.result=result;x.data={state:'consumed',consumedAt:SERVER};
  x.contract={referencePrototype:Ref.prototype,firestore:x.db,defaultConverter:converter,serverTimestamp:SERVER,
    update:Ref.prototype.update,pathGetter:Object.getOwnPropertyDescriptor(Ref.prototype,'path').get,identityToFirestore:converter.toFirestore};
  x.install=()=>{x.hook=installDocumentFlowOwnedUpdateHook({reference:x.reference,binding:x.binding,contract:x.contract});return x.hook;};return x;
}

test('retained update source pins match without importing SDK modules',()=>{
  const retained='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src/';
  assert.equal(hash(fs.readFileSync(retained+'reference/document-reference.js')),DOCUMENT_UPDATE_SOURCE_PINS.documentReference);
  assert.equal(hash(fs.readFileSync(retained+'write-batch.js')),DOCUMENT_UPDATE_SOURCE_PINS.writeBatch);
});

test('consume update composes current witness journal ledger and preserves actual native result',async()=>{
  const x=await fixture();x.install();assert.equal(await x.reference.update(x.data),x.result);await x.ledger.validate();
  assert.equal(x.calls.update,1);assert.equal(x.calls.convert,0);assert.equal(x.rpcs(),2,'one setup create and one consume, not duplicate consume');
  assert.notEqual(x.nativeArgument,x.data);assert.ok(Object.isFrozen(x.nativeArgument));assert.equal(x.nativeArgument.consumedAt,SERVER);
  assert.equal(x.rows.get('sensitiveDownloadApprovals/approval-one').state,'consumed');
  assert.equal(x.ledger.diagnostic().applicationWrites,2);assert.equal(x.journal.diagnostic().plannedWrites,2);assert.equal(x.lines.length,5);
  assert.equal(x.hook.diagnostic().completed,1);assert.equal(x.hook.diagnostic().restored,true);assert.equal(Object.hasOwn(x.reference,'update'),false);
  for(const flag of ['nativeQualified','executionReady','ownershipCredit','cleanupReady'])assert.equal(x.hook.diagnostic()[flag],false);
});

test('input is captured before diagnostic or native callbacks can mutate it',async()=>{
  const x=await fixture({onUpdate(y){y.data.state='mutated';}});
  x.setDiagnostic(d=>{x.data.state='mutated-during-diagnostic';return d;});
  x.install();await x.reference.update(x.data);
  assert.equal(x.rows.get('sensitiveDownloadApprovals/approval-one').state,'consumed');assert.equal(x.calls.convert,0);
});

test('field paths, preconditions, unsupported fields and foreign sentinels denied before native update',async()=>{
  for(const args of [['state','consumed'],[{state:'consumed',consumedAt:SERVER},{exists:true}],
    [{state:'approved',consumedAt:SERVER}],[{state:'consumed',consumedAt:{}}],[{state:'consumed',consumedAt:SERVER,extra:true}]]){
    const x=await fixture();x.install();await assert.rejects(x.reference.update(...args));assert.equal(x.calls.update,0);assert.equal(x.rpcs(),1);
  }
});

test('input accessors and proxies are refused without getter or trap execution',async()=>{
  for(const mode of ['getter','proxy']){
    const x=await fixture();let touched=0;const input={state:'consumed'};
    Object.defineProperty(input,'consumedAt',{enumerable:true,get(){touched++;return SERVER;}});
    const value=mode==='getter'?input:new Proxy(x.data,{getOwnPropertyDescriptor(){touched++;throw Error();}});
    x.install();await assert.rejects(x.reference.update(value));assert.equal(touched,0);assert.equal(x.calls.update,0);
  }
});

test('foreign reference receiver and path fail before dispatch',async()=>{
  for(const mode of ['receiver','path','client','converter']){
    const x=await fixture();x.install();
    if(mode==='path')x.reference._path.relativeName='newHireIntakes/foreign';
    if(mode==='client')x.reference._firestore={};if(mode==='converter')x.reference._converter={};
    await assert.rejects(x.reference.update.call(mode==='receiver'?{}:x.reference,x.data));assert.equal(x.calls.update,0);
  }
});

test('unknown approval cannot acquire update intent in actual ledger',async()=>{
  const x=await fixture();x.reference._path.relativeName='sensitiveDownloadApprovals/foreign';x.install();
  await assert.rejects(x.reference.update(x.data));assert.equal(x.calls.update,0);assert.equal(x.rpcs(),1);
});

test('borrowed retained wrapper and second invocation cannot process twice',async()=>{
  const x=await fixture();x.install();const update=x.reference.update;await update.call(x.reference,x.data);
  await assert.rejects(update.call(x.reference,x.data));assert.equal(x.calls.update,1);assert.equal(x.rpcs(),2);
});

test('path getter close/reentry poisons admission before native dispatch',async()=>{
  const x=await fixture({onPath(y){assert.throws(()=>y.hook.close());}});x.install();
  await assert.rejects(x.reference.update(x.data));assert.equal(x.calls.update,0);assert.equal(x.hook.diagnostic().restored,true);
});

test('lost acknowledgement preserves primary error and pending journal and ledger',async()=>{
  const error=Error('PRIVATE_UPDATE_ACK_LOST'),x=await fixture({throwRpc:error});x.install();
  await assert.rejects(x.reference.update(x.data),e=>e===error);assert.equal(x.calls.update,1);assert.equal(x.rpcs(),2);
  assert.equal(x.ledger.diagnostic().pending,1);assert.equal(x.journal.diagnostic().pending,1);assert.equal(x.hook.diagnostic().completed,0);
  assert.doesNotMatch(JSON.stringify(x.hook.diagnostic()),/PRIVATE_UPDATE/);assert.equal(x.hook.diagnostic().restored,true);
});

test('malformed native response cannot settle consume operation',async()=>{
  const x=await fixture({mutateResponse:r=>({...r,writeResults:[]})});x.install();await assert.rejects(x.reference.update(x.data));
  assert.equal(x.ledger.diagnostic().pending,1);assert.equal(x.hook.diagnostic().completed,0);assert.equal(x.rpcs(),2);
});

test('close while native update pending retains shadows and uncertainty until settlement',async()=>{
  let release;const x=await fixture({holdRpc:new Promise(resolve=>{release=resolve;})});x.install();
  const pending=x.reference.update(x.data);assert.equal(x.calls.update,1);assert.throws(()=>x.hook.close());
  assert.equal(x.hook.diagnostic().busy,true);assert.equal(x.hook.diagnostic().restored,false);
  release();await assert.rejects(pending);assert.equal(x.hook.diagnostic().restored,true);assert.equal(x.rpcs(),2);
});

test('descriptor restoration conflict preserves other writer and denies success',async()=>{
  const other=()=>null,x=await fixture({onUpdate(y){Object.defineProperty(y.reference,'update',{value:other,configurable:true});}});
  x.install();await assert.rejects(x.reference.update(x.data));assert.equal(x.reference.update,other);
  assert.equal(x.hook.diagnostic().completed,0);assert.equal(x.hook.diagnostic().restored,false);assert.ok(x.hook.diagnostic().closure.includes('RESTORE_CONFLICT'));
});

test('prototype drift and existing own update are refused without overwriting',async()=>{
  const other=()=>null,x=await fixture();Object.defineProperty(x.reference,'update',{value:other,configurable:true});assert.throws(x.install);assert.equal(x.reference.update,other);
  const y=await fixture();y.install();y.contract.referencePrototype.update=other;await assert.rejects(y.reference.update(y.data));assert.equal(y.calls.update,0);
});

test('late failed generation poisons an already-installed successor',async()=>{
  const x=await fixture();x.install();const old=x.reference.update;await old.call(x.reference,x.data);let runs=0;
  const binding={async run(){runs++;},close(){},diagnostic:()=>({unsafe:false,closed:false,active:false,preparing:false})};
  const next=installDocumentFlowOwnedUpdateHook({reference:x.reference,binding,contract:x.contract});
  await assert.rejects(old.call(x.reference,x.data));await assert.rejects(x.reference.update(x.data));
  assert.equal(runs,0);assert.equal(next.diagnostic().unsafe,true);assert.equal(x.calls.update,1);
});

test('synchronous native error identity survives rejection and no consume RPC is sent',async()=>{
  const error=Error('PRIVATE_NATIVE_UPDATE'),x=await fixture({onUpdate(){throw error;}});x.install();
  await assert.rejects(x.reference.update(x.data),e=>e===error);assert.equal(x.rpcs(),1);assert.equal(x.hook.diagnostic().completed,0);
  assert.equal(x.hook.diagnostic().restored,true);assert.equal(x.ledger.diagnostic().pending,1);
});

test('concurrent consume attempt poisons first operation without duplicate RPC',async()=>{
  let release;const x=await fixture({holdRpc:new Promise(resolve=>{release=resolve;})});x.install();
  const first=x.reference.update(x.data);await assert.rejects(x.reference.update(x.data));assert.equal(x.calls.update,1);
  assert.equal(x.hook.diagnostic().busy,true);assert.equal(x.hook.diagnostic().restored,false);
  release();await assert.rejects(first);assert.equal(x.rpcs(),2);assert.equal(x.hook.diagnostic().restored,true);assert.equal(x.hook.diagnostic().completed,0);
});

