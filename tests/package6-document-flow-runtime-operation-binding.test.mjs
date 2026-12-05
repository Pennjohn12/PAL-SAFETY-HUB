// Offline composition of the actual reviewed witness, journal and ledger.
// The DB, protobuf response, Timestamp and fsync ports are synthetic models.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual,types} from 'node:util';
const root=process.env.PAL_REPO_ROOT??fileURLToPath(new URL('..',import.meta.url));
const load=name=>import(pathToFileURL(path.join(root,name)));
const {prepareDocumentFlowJourneyPlan,requireDocumentFlowJourneyPlan,exactDocumentFlowRecord}=await load('tools/package6-document-flow-runtime-plan.mjs');
const {createDocumentFlowJourneyJournal}=await load('tools/package6-document-flow-runtime-journal.mjs');
const {planUploadFlowExpectedRecord}=await load('tools/package6-upload-flow-runtime-plan.mjs');
const {buildDocumentFlowLedgerAdaptationSource}=await load('tools/package6-document-flow-runtime-ledger-adaptation.mjs');
const {buildDocumentFlowWitnessSource,captureDocumentCommitRequest,captureDocumentCommitResponse,documentCommitJournalReturn}=await load('tools/package6-document-flow-runtime-witness-source.mjs');
const {withPayrollWitness}=await load('tests/security-emulator/package6-payroll-commit-witness.mjs');
const source=fs.readFileSync(new URL('../tools/package6-document-flow-runtime-operation-binding.mjs',import.meta.url),'utf8');
const createBinding=new Function('types','withPayrollWitness',source.replace(/^import .*;\r?\n/gm,'').replace(/^export /gm,'')+';return createDocumentFlowOperationBinding;')(types,withPayrollWitness);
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

async function fixture({throwRpc,mutateResponse,holdRpc,cancelError,takeChange,diagnosticChange,onJournalWrite,onRead,seedLedger=true}={}){
  const plan=prepareDocumentFlowJourneyPlan({owner:'p6document-'+'a'.repeat(32),sourceBucket:'synthetic-source-bucket',scanBucket:'synthetic-scan-bucket'});
  const rows=new Map(),versions=new Map(),lines=[],events=[];let rpcs=0,revision=1;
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
      if(holdRpc)await holdRpc;
      if(throwRpc)throw throwRpc;
      const response=request.writes.length?{commitTime:proto(stamp),writeResults}:{writeResults:[]};
      return mutateResponse?mutateResponse(response):response;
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
  return {plan,db,ledger,journal,binding,witness,rows,versions,lines,events,row,run,request,marker,rpcs:()=>rpcs,setDiagnostic:fn=>currentDiagnosticChange=fn};
}

test('composes exact corrected ledger and reviewed witness/journal, preserving original native result',async()=>{
  assert.equal(hash(fs.readFileSync(path.join(root,'tools/package6-document-flow-runtime-ledger-adaptation.mjs'))),'d23703d0bbf14fd043a3a8828935596eb347c17e7612002c304a0e845b0e129b');
  const x=await fixture(),changes=[x.row(),x.row('publicIntakeUploadAuthorizations/grant-one',{state:'issued'},'create')];
  assert.equal(await x.run(changes),x.marker);await x.ledger.validate();
  assert.equal(x.binding.diagnostic().completed,1);assert.equal(x.binding.diagnostic().unsafe,false);
  assert.equal(x.ledger.diagnostic().applicationWrites,2);assert.equal(x.ledger.diagnostic().seedWrites,1);
  assert.equal(x.journal.diagnostic().plannedWrites,2);assert.equal(x.journal.diagnostic().pending,0);
  assert.equal(x.lines.length,3,'one header plus one plan/observe pair, no duplicate accounting');
  assert.equal(x.rpcs(),1);for(const key of ['executionReady','nativeQualified','ownershipCredit','cleanupReady'])assert.equal(x.binding.diagnostic()[key],false);
  assert.equal(typeof x.binding.cleanup,'undefined');
});

test('successful observed zero-write commit preserves result with no ledger/journal credit',async()=>{
  const x=await fixture();assert.equal(await x.run([]),x.marker);
  assert.equal(x.rpcs(),1);assert.equal(x.ledger.diagnostic().applicationWrites,0);assert.equal(x.ledger.diagnostic().pending,0);
  assert.equal(x.journal.diagnostic().plannedWrites,0);assert.equal(x.lines.length,1);assert.equal(x.binding.diagnostic().completed,1);
});

test('a callback return without any witnessed commit is not an accepted empty transaction',async()=>{
  const x=await fixture();await assert.rejects(x.run([],async()=>x.marker));
  assert.equal(x.binding.diagnostic().primary,'WITNESS_ASSOCIATION');assert.equal(x.binding.diagnostic().completed,0);assert.equal(x.rpcs(),0);
});

test('ordered path mismatch is refused before real journal accounting or modeled RPC',async()=>{
  const x=await fixture(),changes=[x.row(),x.row('publicIntakeUploadAuthorizations/grant-one',{state:'issued'},'create')];
  await assert.rejects(x.run(changes,()=>x.db.request('commit',x.request([...changes].reverse()))));
  assert.equal(x.rpcs(),0);assert.equal(x.journal.diagnostic().plannedWrites,0);assert.equal(x.ledger.diagnostic().pending,1);
  assert.equal(x.binding.diagnostic().primary,'REQUEST_PATH_ASSOCIATION');
});

test('foreign native path and empty intent with unexpected write are refused before RPC',async()=>{
  for(const mode of ['foreign','empty']){
    const x=await fixture(),changes=[x.row()];const actual=mode==='foreign'?[x.row('newHireIntakes/foreign')]:changes;
    await assert.rejects(x.run(mode==='empty'?[]:changes,()=>x.db.request('commit',x.request(actual))));
    assert.equal(x.rpcs(),0);assert.equal(x.journal.diagnostic().plannedWrites,0);
  }
});

test('native action rejection remains primary when cancellation also fails',async()=>{
  const primary=Error('SYNTHETIC_PRIVATE_PRIMARY'),closure=Error('SYNTHETIC_PRIVATE_CANCEL'),x=await fixture({cancelError:closure});
  await assert.rejects(x.run([x.row()],async()=>{throw primary;}),error=>error===primary);
  const d=x.binding.diagnostic();assert.equal(d.primary,'WITNESS_ACTION');assert.deepEqual(d.closure,['WITNESS_CANCEL']);
  assert.equal(JSON.stringify(d).includes('SYNTHETIC_PRIVATE'),false);assert.equal(x.rpcs(),0);assert.equal(x.ledger.diagnostic().pending,1);
});

test('lost acknowledgement preserves both journals pending and never resends',async()=>{
  const primary=Error('SYNTHETIC_LOST_ACK'),x=await fixture({throwRpc:primary});
  await assert.rejects(x.run(),error=>error===primary);
  assert.equal(x.rpcs(),1);assert.equal(x.journal.diagnostic().pending,1);assert.equal(x.ledger.diagnostic().pending,1);
  await assert.rejects(x.run());assert.equal(x.rpcs(),1);assert.equal(x.binding.diagnostic().completed,0);
});

test('malformed native response cannot settle the ledger',async()=>{
  const x=await fixture({mutateResponse:response=>({...response,writeResults:[]})});await assert.rejects(x.run());
  assert.equal(x.rpcs(),1);assert.equal(x.journal.diagnostic().pending,1);assert.equal(x.ledger.diagnostic().pending,1);
  assert.equal(x.ledger.diagnostic().applicationWrites,0);
});

test('two commit RPC attempts in one native action are not silently combined',async()=>{
  const x=await fixture(),changes=[x.row()];await assert.rejects(x.run(changes,async()=>{
    await x.db.request('commit',x.request(changes));await x.db.request('commit',x.request(changes));return x.marker;
  }));
  assert.equal(x.rpcs(),1);assert.equal(x.journal.diagnostic().plannedWrites,1);assert.equal(x.ledger.diagnostic().applicationWrites,0);
  assert.equal(x.ledger.diagnostic().pending,1);
});

test('close reentry during prewrite refuses dispatch after journal admission',async()=>{
  const x=await fixture({onJournalWrite:binding=>{if(binding)assert.throws(()=>binding.close());}});
  await assert.rejects(x.run());assert.equal(x.rpcs(),0);assert.equal(x.binding.diagnostic().unsafe,true);
  assert.equal(x.journal.diagnostic().pending,1);assert.equal(x.ledger.diagnostic().pending,1);
});

test('cancellation failure after returned RPC cannot publish success or bind content',async()=>{
  const closure=Error('SYNTHETIC_CANCEL'),x=await fixture({cancelError:closure});
  await assert.rejects(x.run(),error=>error===closure);assert.equal(x.rpcs(),1);
  assert.deepEqual(x.binding.diagnostic().closure,['WITNESS_CANCEL']);assert.equal(x.ledger.diagnostic().applicationWrites,0);
  assert.equal(x.ledger.diagnostic().pending,1);assert.equal(x.binding.diagnostic().completed,0);
});

test('mutating SDK intent after preparation cannot launder the actual committed content',async()=>{
  const x=await fixture(),changes=[x.row()];await assert.rejects(x.run(changes,async()=>{
    changes[0].value.marker='mutated';await x.db.request('commit',x.request(changes));return x.marker;
  }));
  assert.equal(x.rpcs(),1);assert.equal(x.ledger.diagnostic().applicationWrites,0);assert.equal(x.ledger.diagnostic().pending,1);
});

test('caught native observer failure cannot be converted into callback success',async()=>{
  const x=await fixture({mutateResponse:()=>({writeResults:[]})}),changes=[x.row()];
  await assert.rejects(x.run(changes,async()=>{try{await x.db.request('commit',x.request(changes));}catch{}return x.marker;}));
  assert.equal(x.binding.diagnostic().completed,0);assert.equal(x.ledger.diagnostic().pending,1);
});

test('late native request and subsequent retry cannot obtain new acceptance',async()=>{
  const x=await fixture();await x.run();await assert.rejects(x.db.request('commit',x.request([x.row()])));
  assert.equal(x.rpcs(),1);await assert.rejects(x.run());assert.equal(x.rpcs(),1);assert.equal(x.binding.diagnostic().completed,1);
});

test('a receipt substituted across paths fails before ledger observation',async()=>{
  const x=await fixture({takeChange:receipt=>({...receipt,writes:receipt.writes.map(row=>({...row,path:'publicIntakeUploadAuthorizations/foreign'}))})});
  await assert.rejects(x.run());assert.equal(x.binding.diagnostic().primary,'RECEIPT_PATH_ASSOCIATION');assert.equal(x.ledger.diagnostic().applicationWrites,0);
});

test('close during ledger readback blocks result and credit after native operation',async()=>{
  const x=await fixture({onRead:binding=>{if(binding)assert.throws(()=>binding.close());}});
  await assert.rejects(x.run());assert.equal(x.rpcs(),1);assert.equal(x.binding.diagnostic().completed,0);assert.equal(x.ledger.diagnostic().applicationWrites,0);
});

test('autoallocated add and intake setup cannot masquerade as supported operations',async()=>{
  for(const kind of ['AUTOALLOCATED_ADD','INTAKE_SEED']){
    const x=await fixture();let actions=0;
    await assert.rejects(x.binding.run({kind,writes:[],action:async()=>{actions++;}}));assert.equal(actions,0);assert.equal(x.rpcs(),0);
  }
});

test('reentrant diagnostic cannot turn an unsafe empty operation into success',async()=>{
  const x=await fixture({diagnosticChange:(d,binding)=>{if(d.phase==='RETURNED')assert.throws(()=>binding.close());return d;}});
  await assert.rejects(x.run([]));assert.equal(x.binding.diagnostic().completed,0);assert.equal(x.binding.diagnostic().unsafe,true);
});

test('diagnostic getters and crossed association do not publish a result',async()=>{
  let invoked=0;const x=await fixture({diagnosticChange:d=>({...d,get association(){invoked++;return d.association;}})});
  await assert.rejects(x.run([]));assert.equal(invoked,0);assert.equal(x.binding.diagnostic().completed,0);
  const y=await fixture({diagnosticChange:d=>({...d,association:{...d.association,requestWrites:1}})});
  await assert.rejects(y.run([]));assert.equal(y.binding.diagnostic().completed,0);
});

test('distinct sequential operations consume separate observed associations exactly once',async()=>{
  const x=await fixture();await x.run();await x.run([x.row(x.plan.intakePath,{marker:'second',changedAt:SERVER})]);await x.run([]);
  assert.equal(x.rpcs(),3);assert.equal(x.binding.diagnostic().completed,3);assert.equal(x.ledger.diagnostic().applicationWrites,2);
  assert.equal(x.lines.length,5);assert.equal(x.journal.diagnostic().plannedWrites,2);await x.ledger.validate();
});

test('unawaited late commit retains primary take failure and closure uncertainty without success',async()=>{
  let release;const held=new Promise(resolve=>{release=resolve;}),x=await fixture({holdRpc:held});
  let late;await assert.rejects(x.run([x.row()],()=>{
    late=x.db.request('commit',x.request([x.row()]));late.catch(()=>{});return x.marker;
  }));
  assert.equal(x.binding.diagnostic().primary,'WITNESS_TAKE');assert.deepEqual(x.binding.diagnostic().closure,['WITNESS_CANCEL']);
  assert.equal(x.binding.diagnostic().completed,0);assert.equal(x.ledger.diagnostic().pending,1);assert.equal(x.journal.diagnostic().pending,1);
  release();await assert.rejects(late);assert.equal(x.rpcs(),1);assert.equal(x.binding.diagnostic().completed,0);
});

test('stale previously observed zero-write diagnostic cannot qualify the first controller operation',async()=>{
  const x=await fixture();x.witness.begin();await x.db.request('commit',x.request([]));x.witness.take();x.witness.cancel();
  const stale=x.witness.diagnostic();assert.equal(stale.association.requestWrites,0);x.setDiagnostic(()=>stale);
  await assert.rejects(x.run([],async()=>x.marker));
  assert.equal(x.rpcs(),1);assert.equal(x.binding.diagnostic().completed,0);assert.equal(x.binding.diagnostic().primary,'WITNESS_ASSOCIATION');
});

test('prestate diagnostic reentry cannot dispatch a competing operation during preparation',async()=>{
  const x=await fixture();let attacked=false,nested;
  x.setDiagnostic(d=>{
    if(!attacked&&d.phase==='IDLE'){
      attacked=true;nested=x.run([]);nested.catch(()=>{});
    }
    return d;
  });
  await assert.rejects(x.run());await assert.rejects(nested);
  assert.equal(attacked,true);assert.equal(x.rpcs(),0);
  assert.equal(x.binding.diagnostic().unsafe,true);assert.equal(x.binding.diagnostic().completed,0);
  assert.equal(x.journal.diagnostic().plannedWrites,0);
});

test('empty operation refuses an independently failed closed pending or unseeded ledger before dispatch',async()=>{
  for(const state of ['failed','closed','pending','unseeded']){
    const x=await fixture({seedLedger:state!=='unseeded'});
    if(state==='failed')assert.throws(()=>x.ledger.fail());
    if(state==='closed')x.ledger.close();
    if(state==='pending')x.ledger.begin({kind:'JOURNEY',writes:[x.row()]});
    await assert.rejects(x.run([]));
    assert.equal(x.rpcs(),0);assert.equal(x.binding.diagnostic().completed,0);assert.equal(x.binding.diagnostic().unsafe,true);
  }
});

test('ledger closure during an empty RPC cannot publish a successful result',async()=>{
  const x=await fixture();await assert.rejects(x.run([],async()=>{
    await x.db.request('commit',x.request([]));x.ledger.close();return x.marker;
  }));
  assert.equal(x.rpcs(),1);assert.equal(x.binding.diagnostic().completed,0);assert.equal(x.binding.diagnostic().unsafe,true);
  assert.equal(x.ledger.diagnostic().applicationWrites,0);
});
