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

import {installDocumentFlowOwnedAddHook} from '../tools/package6-document-flow-runtime-add-hook-source.mjs';
// This MODEL follows the retained add -> doc -> create -> batch-converter chain.
// It calls the original methods on their original receivers, but imports no SDK.
async function fixture(options={}){
  const x=await baseFixture(options),calls={add:0,doc:0,create:0,convert:0,path:0};
  const refs=[],converter={toFirestore(data){calls.convert++;return data;}};
  const nativeResult=Object.freeze({writeResult:true});
  class Ref {
    constructor(){this._firestore=x.db;this._converter=converter;this._path={relativeName:'sensitiveDownloadApprovals/approval-one'};}
    get path(){calls.path++;options.onPath?.(x);return this._path.relativeName;}
    create(data){
      assert.equal(this,refs[0]);calls.create++;options.onCreate?.(x);
      const actual=this._converter.toFirestore(data);
      return x.db.request('commit',x.request([x.row(this._path.relativeName,actual,'create')])).then(()=>nativeResult);
    }
  }
  class Collection {
    constructor(){this._firestore=x.db;this._queryOptions={converter};}
    doc(){assert.equal(this,x.collection);calls.doc++;const ref=new Ref();refs.push(ref);options.onDoc?.(ref,x);return ref;}
    add(data){
      assert.equal(this,x.collection);calls.add++;
      this._queryOptions.converter.toFirestore(data); // first native conversion/validation
      options.onAdd?.(x,data);
      const ref=this.doc();options.afterDoc?.(x,ref);
      return ref.create(data).then(result=>{x.observedWriteResult=result;return ref;});
    }
  }
  x.collection=new Collection();x.calls=calls;x.refs=refs;x.converter=converter;x.nativeResult=nativeResult;
  x.contract={collectionPrototype:Collection.prototype,referencePrototype:Ref.prototype,firestore:x.db,defaultConverter:converter,
    add:Collection.prototype.add,doc:Collection.prototype.doc,create:Ref.prototype.create,
    pathGetter:Object.getOwnPropertyDescriptor(Ref.prototype,'path').get,identityToFirestore:converter.toFirestore};
  x.install=()=>{x.hook=installDocumentFlowOwnedAddHook({collection:x.collection,binding:x.binding,contract:x.contract});return x.hook;};
  x.data={state:'requested',requestedAt:SERVER};return x;
}

test('owned allocation composes actual witness, journal, ledger; preserves native reference and converter call count',async()=>{
  const x=await fixture(),cp=x.contract.collectionPrototype,rp=x.contract.referencePrototype;
  const before={add:Object.getOwnPropertyDescriptor(cp,'add'),doc:Object.getOwnPropertyDescriptor(cp,'doc'),create:Object.getOwnPropertyDescriptor(rp,'create')};
  x.install();const result=await x.collection.add(x.data);assert.equal(result,x.refs[0]);
  assert.equal(x.observedWriteResult,x.nativeResult);
  assert.deepEqual(x.calls,{add:1,doc:1,create:1,convert:2,path:2});assert.equal(x.rpcs(),1);
  await x.ledger.validate();assert.equal(x.ledger.diagnostic().applicationWrites,1);assert.equal(x.ledger.diagnostic().pending,0);
  assert.equal(x.binding.diagnostic().completed,1);assert.equal(x.journal.diagnostic().plannedWrites,1);assert.equal(x.lines.length,3);
  assert.equal(x.rows.get('sensitiveDownloadApprovals/approval-one').state,'requested');
  for(const [target,key]of [[x.collection,'add'],[x.collection,'doc'],[result,'create']])assert.equal(Object.hasOwn(target,key),false);
  assert.deepEqual(Object.getOwnPropertyDescriptor(cp,'add'),before.add);assert.deepEqual(Object.getOwnPropertyDescriptor(cp,'doc'),before.doc);assert.deepEqual(Object.getOwnPropertyDescriptor(rp,'create'),before.create);
  assert.equal(x.hook.diagnostic().completed,1);assert.equal(x.hook.diagnostic().restored,true);
  for(const key of ['nativeQualified','executionReady','ownershipCredit','cleanupReady'])assert.equal(x.hook.diagnostic()[key],false);
});

test('custom converter rejected without invocation or shadow installation',async()=>{
  const x=await fixture();let calls=0;x.collection._queryOptions.converter={toFirestore(){calls++;throw Error('SECRET');}};
  assert.throws(x.install);assert.equal(calls,0);assert.equal(x.rpcs(),0);assert.equal(Object.hasOwn(x.collection,'add'),false);
});

test('accessor/proxy method or converter inputs are rejected without executing getters/traps',async()=>{
  for(const kind of ['method','converter','proxy']){
    const x=await fixture();let calls=0;
    if(kind==='method')Object.defineProperty(x.contract.collectionPrototype,'add',{get(){calls++;return ()=>{};}});
    if(kind==='converter')Object.defineProperty(x.converter,'toFirestore',{get(){calls++;return ()=>{};}});
    if(kind==='proxy')x.contract.collectionPrototype=new Proxy(x.contract.collectionPrototype,{getOwnPropertyDescriptor(){calls++;throw Error();}});
    assert.throws(x.install);assert.equal(calls,0);assert.equal(x.rpcs(),0);
  }
});

test('existing own shadow and a second installer cannot steal the collection',async()=>{
  const x=await fixture();Object.defineProperty(x.collection,'doc',{value:()=>null,configurable:true});assert.throws(x.install);assert.equal(x.rpcs(),0);
  const y=await fixture();y.install();assert.throws(y.install);y.hook.close();assert.equal(Object.hasOwn(y.collection,'add'),false);
});

test('borrowed add/doc and unscoped allocation deny before original methods',async()=>{
  for(const kind of ['borrow-add','borrow-doc','outside-doc']){
    const x=await fixture();x.install();
    assert.throws(()=>kind==='borrow-add'?x.collection.add.call({},x.data):kind==='borrow-doc'?x.collection.doc.call({}):x.collection.doc());
    assert.equal(x.calls.add,0);assert.equal(x.calls.doc,0);assert.equal(x.rpcs(),0);assert.throws(()=>x.hook.close());
  }
});

test('captured stale wrappers cannot issue a second operation after restoration',async()=>{
  const x=await fixture();x.install();const savedAdd=x.collection.add,savedDoc=x.collection.doc;
  await savedAdd.call(x.collection,x.data);
  assert.throws(()=>savedAdd.call(x.collection,x.data));assert.throws(()=>savedDoc.call(x.collection));assert.equal(x.rpcs(),1);
});

test('wrong allocation path and foreign reference cannot reach native create',async()=>{
  for(const kind of ['path','client','converter','prototype']){
    const x=await fixture({onDoc(ref){if(kind==='path')ref._path.relativeName='newHireIntakes/foreign';if(kind==='client')ref._firestore={};if(kind==='converter')ref._converter={};if(kind==='prototype')Object.setPrototypeOf(ref,{});}});
    x.install();assert.throws(()=>x.collection.add(x.data));assert.equal(x.calls.create,0);assert.equal(x.rpcs(),0);assert.equal(x.hook.diagnostic().restored,true);
  }
});

test('caught allocation/close reentry poisons outer operation before dispatch',async()=>{
  for(const kind of ['allocation','close']){
    const x=await fixture({onPath(y){assert.throws(()=>kind==='close'?y.hook.close():y.collection.doc());}});
    x.install();assert.throws(()=>x.collection.add(x.data));assert.equal(x.calls.create,0);assert.equal(x.rpcs(),0);assert.equal(x.hook.diagnostic().unsafe,true);
  }
});

test('duplicate allocation and descriptor drift are refused before create',async()=>{
  for(const kind of ['duplicate','method','converter']){
    const x=await fixture({afterDoc(y){if(kind==='duplicate')y.collection.doc();if(kind==='method')y.contract.referencePrototype.create=()=>{};if(kind==='converter')y.converter.toFirestore=()=>({});}});
    x.install();assert.throws(()=>x.collection.add(x.data));assert.equal(x.calls.create,0);assert.equal(x.rpcs(),0);
  }
});

test('lost acknowledgement preserves primary error and pending evidence, never retries',async()=>{
  const error=Error('PRIVATE_ACK_LOSS'),x=await fixture({throwRpc:error});x.install();const add=x.collection.add;
  await assert.rejects(add.call(x.collection,x.data),e=>e===error);assert.equal(x.rpcs(),1);
  assert.equal(x.ledger.diagnostic().pending,1);assert.equal(x.journal.diagnostic().pending,1);assert.equal(x.hook.diagnostic().completed,0);
  assert.equal(x.hook.diagnostic().restored,true);assert.equal(JSON.stringify(x.hook.diagnostic()).includes('PRIVATE_ACK'),false);
  assert.throws(()=>add.call(x.collection,x.data));assert.equal(x.rpcs(),1);
});

test('malformed receipt and serialized-content drift cannot publish successful add',async()=>{
  for(const kind of ['receipt','value']){
    const x=await fixture(kind==='receipt'?{mutateResponse:r=>({...r,writeResults:[]})}:{onCreate(y){y.data.state='changed-after-capture';}});
    x.install();await assert.rejects(x.collection.add(x.data));assert.equal(x.rpcs(),1);assert.equal(x.ledger.diagnostic().pending,1);assert.equal(x.hook.diagnostic().completed,0);
  }
});

test('close during held commit preserves active uncertainty and shadows until settlement',async()=>{
  let release;const holdRpc=new Promise(resolve=>{release=resolve;});const x=await fixture({holdRpc});x.install();
  const pending=x.collection.add(x.data);assert.equal(x.rpcs(),1);assert.throws(()=>x.hook.close());
  assert.equal(x.hook.diagnostic().active,true);assert.equal(x.hook.diagnostic().restored,false);assert.equal(Object.hasOwn(x.refs[0],'create'),true);
  release();await assert.rejects(pending);assert.equal(x.hook.diagnostic().active,false);assert.equal(x.hook.diagnostic().restored,true);assert.equal(x.rpcs(),1);
});

test('restoration conflict is preserved rather than overwritten or reported successful',async()=>{
  const other=()=>null;const x=await fixture({onCreate(y){Object.defineProperty(y.collection,'add',{value:other,configurable:true});}});
  x.install();await assert.rejects(x.collection.add(x.data));assert.equal(x.collection.add,other);
  assert.equal(x.hook.diagnostic().restored,false);assert.ok(x.hook.diagnostic().closure.includes('RESTORE_CONFLICT'));assert.equal(x.hook.diagnostic().completed,0);
});

test('unobserved or substituted add result is not acceptance',async()=>{
  for(const mode of ['no-allocation','substituted']){
    const x=await fixture();const original=x.contract.add;
    const changed=mode==='no-allocation'?function(){return Promise.resolve({});}:function(data){return original.call(this,data).then(()=>({}));};
    x.contract.collectionPrototype.add=changed;x.contract.add=changed;x.install();
    await assert.rejects(x.collection.add(x.data));assert.equal(x.hook.diagnostic().completed,0);assert.equal(x.rpcs(),mode==='no-allocation'?0:1);
  }
});

test('premature native add return retains pending shadows until captured create settles',async()=>{
  let release;const x=await fixture({holdRpc:new Promise(resolve=>{release=resolve;})});
  const original=x.contract.add;
  x.contract.add=function(data){original.call(this,data).catch(()=>{});return Promise.resolve(x.refs[0]);};
  x.contract.collectionPrototype.add=x.contract.add;x.install();
  await assert.rejects(x.collection.add(x.data));assert.equal(x.rpcs(),1);
  assert.equal(x.hook.diagnostic().active,true);assert.equal(x.hook.diagnostic().restored,false);
  release();await new Promise(resolve=>setImmediate(resolve));
  assert.equal(x.hook.diagnostic().active,false);assert.equal(x.hook.diagnostic().restored,true);
});

test('synchronous original error after dispatch preserves error and pending operation lifetime',async()=>{
  let release;const error=Error('ORIGINAL_SYNC_ERROR'),x=await fixture({holdRpc:new Promise(resolve=>{release=resolve;})});
  const original=x.contract.add;
  x.contract.add=function(data){original.call(this,data).catch(()=>{});throw error;};
  x.contract.collectionPrototype.add=x.contract.add;x.install();
  assert.throws(()=>x.collection.add(x.data),e=>e===error);assert.equal(x.hook.diagnostic().active,true);
  assert.equal(x.hook.diagnostic().restored,false);assert.equal(x.rpcs(),1);
  release();await new Promise(resolve=>setImmediate(resolve));assert.equal(x.hook.diagnostic().restored,true);
  assert.equal(x.hook.diagnostic().completed,0);
});

test('caught duplicate reference create denies the operation rather than sending twice',async()=>{
  const x=await fixture();x.contract.add=function(data){
    this._queryOptions.converter.toFirestore(data);const ref=this.doc(),pending=ref.create(data);
    assert.throws(()=>ref.create(data));return pending.then(()=>ref);
  };
  x.contract.collectionPrototype.add=x.contract.add;x.install();await assert.rejects(x.collection.add(x.data));
  assert.equal(x.rpcs(),1);assert.equal(x.calls.create,1);assert.equal(x.hook.diagnostic().completed,0);
});

test('mutated native reference path at return cannot publish a foreign-looking reference',async()=>{
  const x=await fixture();const original=x.contract.add;
  x.contract.add=function(data){return original.call(this,data).then(ref=>{ref._path.relativeName='sensitiveDownloadApprovals/another';return ref;});};
  x.contract.collectionPrototype.add=x.contract.add;x.install();await assert.rejects(x.collection.add(x.data));
  assert.equal(x.rpcs(),1);assert.equal(x.hook.diagnostic().completed,0);assert.equal(x.hook.diagnostic().primary,'RETURNED_PATH_DRIFT');
});

test('post-dispatch method drift cannot publish acceptance or overwrite native prototype',async()=>{
  let release;const x=await fixture({holdRpc:new Promise(resolve=>{release=resolve;})});x.install();
  const pending=x.collection.add(x.data),other=()=>null;x.contract.referencePrototype.create=other;
  release();await assert.rejects(pending);assert.equal(x.hook.diagnostic().completed,0);assert.equal(x.contract.referencePrototype.create,other);
});

test('existing reference create shadow is preserved and no create RPC is sent',async()=>{
  const other=()=>null,x=await fixture({onDoc(ref){Object.defineProperty(ref,'create',{value:other,configurable:true});}});
  x.install();assert.throws(()=>x.collection.add(x.data));assert.equal(x.rpcs(),0);assert.equal(x.refs[0].create,other);
});

test('a failed collection cannot be reused by a new hook generation',async()=>{
  const x=await fixture({throwRpc:Error('LOST_ACK')});x.install();await assert.rejects(x.collection.add(x.data));
  assert.equal(x.hook.diagnostic().restored,true);assert.throws(x.install);assert.equal(x.rpcs(),1);
});

test('late failure from a restored generation poisons an already-installed successor before dispatch',async()=>{
  const x=await fixture();x.install();const oldAdd=x.collection.add;await oldAdd.call(x.collection,x.data);
  let runs=0;
  const freshBinding={async run(){runs++;},close(){},diagnostic:()=>({unsafe:false,closed:false,active:false,preparing:false})};
  const successor=installDocumentFlowOwnedAddHook({collection:x.collection,binding:freshBinding,contract:x.contract});
  assert.throws(()=>oldAdd.call(x.collection,x.data));
  await assert.rejects(async()=>x.collection.add(x.data));
  assert.equal(runs,0);assert.equal(x.calls.add,1);assert.equal(successor.diagnostic().unsafe,true);assert.equal(x.rpcs(),1);
});

