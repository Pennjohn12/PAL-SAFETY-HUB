import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual,types} from 'node:util';
import {reviewTransactionHookSources,reviewTransactionValueSources,createDocumentTransactionHook,createDocumentTransactionValueContract} from '../tools/package6-document-flow-runtime-transaction-hook-source.mjs';
import {createDocumentFlowOperationBinding} from '../tools/package6-document-flow-runtime-operation-binding.mjs';
import {prepareDocumentFlowJourneyPlan,requireDocumentFlowJourneyPlan,exactDocumentFlowRecord} from '../tools/package6-document-flow-runtime-plan.mjs';
import {createDocumentFlowJourneyJournal} from '../tools/package6-document-flow-runtime-journal.mjs';
import {planUploadFlowExpectedRecord} from '../tools/package6-upload-flow-runtime-plan.mjs';
import {buildDocumentFlowLedgerAdaptationSource} from '../tools/package6-document-flow-runtime-ledger-adaptation.mjs';
import {buildDocumentFlowWitnessSource,captureDocumentCommitRequest,captureDocumentCommitResponse,documentCommitJournalReturn} from '../tools/package6-document-flow-runtime-witness-source.mjs';
const retained='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src/';
const transaction=fs.readFileSync(retained+'transaction.js'),writeBatch=fs.readFileSync(retained+'write-batch.js');
const reviewed=reviewTransactionHookSources({transaction,writeBatch});
const timestamp=fs.readFileSync(retained+'timestamp.js'),fieldValue=fs.readFileSync(retained+'field-value.js');
// ONLY the hash-validated retained runTransactionOnce method is evaluated.
// No SDK module/constructor/dependency graph is imported, linked or evaluated.
const runOnce=new Function('logger_1',`return ({${reviewed.runOnceSource}}).runTransactionOnce;`)({logger(){}});
const hash=value=>createHash('sha256').update(value).digest('hex');
const snapshot=value=>{
  if(value===null||typeof value!=='object')return value;
  return Object.freeze(Object.fromEntries(Object.entries(value).map(([k,v])=>[k,snapshot(v)])));
};
function fixture({binding,commit,rollback,snapshotPort=snapshot,reference,admit=()=>true,runOncePort=runOnce,valueContract,afterWrite}={}){
  const calls=[],refs=new WeakMap(),tx={_writeBatch:{}},result=Object.freeze({original:true});let hook;
  const ref={};refs.set(ref,{path:'publicIntakeSubmissions/fixture',defaultConverter:true});
  const methods={runTransactionOnce:runOncePort,
    create(r,data){assert.equal(this,tx);calls.push(['create',r,data]);afterWrite?.();return this;},
    set(r,data,options){assert.equal(this,tx);calls.push(['set',r,data,options]);return this;},
    update(r,data){assert.equal(this,tx);calls.push(['update',r,data]);return this;},
    delete(){throw Error('NEVER_DELETE');},
    async commit(){calls.push(['commit']);return commit?.(tx,calls);},
    async rollback(){calls.push(['rollback']);return rollback?.();}};
  const observed=[];
  binding??={async run(input){observed.push(input);assert.equal(input.kind,'JOURNEY');return input.action();}};
  hook=createDocumentTransactionHook({transaction:tx,methods,binding,admit,valueContract,
    resolveReference:reference??(r=>refs.get(r)),snapshotValue:value=>snapshotPort(value,hook)});
  return {tx,ref,result,calls,observed,hook,methods};
}
function sdkValues(){
  let toProtoCalls=0;
  // Injected fake classes ONLY: retained SDK classes/modules are NOT evaluated.
  class Timestamp{
    constructor(seconds,nanoseconds=0){this._seconds=seconds;this._nanoseconds=nanoseconds;}
    get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}
    toProto(){toProtoCalls++;throw Error('NO_EXTRA_SERIALIZATION');}
  }
  class ServerTimestamp{toProto(){toProtoCalls++;throw Error('NO_EXTRA_SERIALIZATION');}}
  class DeleteValue{toProto(){toProtoCalls++;throw Error('NO_EXTRA_SERIALIZATION');}}
  const serverTimestamp=new ServerTimestamp(),deleteSentinel=new DeleteValue();
  const contract=createDocumentTransactionValueContract({Timestamp,serverTimestamp,deleteSentinel});
  return {Timestamp,serverTimestamp,deleteSentinel,contract,toProtoCalls:()=>toProtoCalls};
}
test('shared value contract clones exact Timestamp math and preserves singleton identities without mutation',()=>{
  const sdk=sdkValues(),original=new sdk.Timestamp(-1,999999999),source={when:original,server:sdk.serverTimestamp,remove:sdk.deleteSentinel};
  const copy=sdk.contract.snapshotValue(source);
  assert.notEqual(copy.when,original);assert.equal(Object.getPrototypeOf(copy.when),sdk.Timestamp.prototype);
  assert.deepEqual(sdk.contract.readTimestamp(copy.when),{seconds:-1,nanoseconds:999999999});
  assert.equal(sdk.contract.isTimestamp(copy.when),true);assert.equal(Object.isFrozen(copy.when),true);
  assert.equal(copy.server,sdk.serverTimestamp);assert.equal(copy.remove,sdk.deleteSentinel);
  assert.equal(sdk.contract.isServerTimestamp(copy.server),true);assert.equal(sdk.contract.isDelete(copy.remove),true);
  assert.equal(Object.isFrozen(sdk.serverTimestamp),false);assert.equal(Object.isFrozen(sdk.deleteSentinel),false);
  original._seconds=5;assert.equal(copy.when.seconds,-1);assert.equal(sdk.toProtoCalls(),0);
});
test('Timestamp ranges and nanos are exact; same-prototype shape establishes value not origin',()=>{
  for(const [seconds,nanoseconds]of [[-62135596800,0],[253402300799,999999999],[0,1]]){
    const sdk=sdkValues(),input=Object.create(sdk.Timestamp.prototype);
    input._seconds=seconds;input._nanoseconds=nanoseconds;
    assert.deepEqual(sdk.contract.readTimestamp(sdk.contract.snapshotValue({time:input}).time),{seconds,nanoseconds});
    assert.equal(sdk.contract.diagnostic().ownershipCredit,false);
  }
  for(const [seconds,nanos]of [[-62135596801,0],[253402300800,0],[1,-1],[1,1e9],[1,0.5],[NaN,0]]){
    const sdk=sdkValues();assert.throws(()=>sdk.contract.snapshotValue({time:new sdk.Timestamp(seconds,nanos)}));
  }
});
test('snapshot rejects subclasses, extra fields, accessors, unknown transforms and proxies',()=>{
  for(const make of [sdk=>new(class extends sdk.Timestamp{})(1,2),
    sdk=>Object.assign(new sdk.Timestamp(1,2),{extra:true}),
    sdk=>{const time=new sdk.Timestamp(1,2);Object.defineProperty(time,'_seconds',{get(){throw Error('GETTER');}});return time;},
    ()=>new(class UnknownTransform{})(),sdk=>new Proxy(new sdk.Timestamp(1,2),{})]){
    const sdk=sdkValues();assert.throws(()=>sdk.contract.snapshotValue({time:make(sdk)}));
  }
});
test('only module-created private value contracts can admit nonplain snapshots',()=>{
  assert.throws(()=>fixture({valueContract:{snapshotValue:snapshot,isAtom:()=>true}}));
  const sdk=sdkValues(),other=sdkValues();
  assert.equal(sdk.contract.isTimestamp(new other.Timestamp(1,2)),false);
  assert.equal(sdk.contract.isServerTimestamp(other.serverTimestamp),false);
  assert.equal(sdk.contract.isTimestamp({_seconds:1,_nanoseconds:2}),false);
  assert.throws(()=>sdk.contract.snapshotValue({server:Object.create(Object.getPrototypeOf(sdk.serverTimestamp))}));
});
test('constructor/prototype/sentinel descriptor drift poisons shared contract without method calls',()=>{
  for(const change of [sdk=>{sdk.serverTimestamp.extra=true;},sdk=>{sdk.Timestamp.prototype.toProto=()=>{};},
    sdk=>{Object.setPrototypeOf(sdk.deleteSentinel,{});},sdk=>{Object.defineProperty(sdk.Timestamp,'extra',{value:true});}]){
    const sdk=sdkValues();change(sdk);assert.throws(()=>sdk.contract.snapshotValue({n:1}));
    assert.equal(sdk.contract.diagnostic().unsafe,true);assert.equal(sdk.toProtoCalls(),0);
  }
});
test('hook rechecks shared SDK descriptor state before and after native writes',async()=>{
  const sdk=sdkValues(),x=fixture({valueContract:sdk.contract,afterWrite:()=>{sdk.serverTimestamp.extra=true;}});
  await assert.rejects(x.hook.run(async tx=>tx.create(x.ref,{when:new sdk.Timestamp(1,2),server:sdk.serverTimestamp})));
  assert.equal(x.calls.filter(c=>c[0]==='create').length,1);assert.equal(x.observed.length,0);
});
test('descriptor drift before callback prevents it, and during commit prevents late success',async()=>{
  const sdk=sdkValues(),x=fixture({valueContract:sdk.contract});sdk.Timestamp.prototype.toProto=()=>{};
  let callbacks=0;await assert.rejects(x.hook.run(async()=>{callbacks++;}));assert.equal(callbacks,0);
  const sdk2=sdkValues(),y=fixture({valueContract:sdk2.contract,commit:async()=>{sdk2.serverTimestamp.extra=true;}});
  await assert.rejects(y.hook.run(async tx=>tx.create(y.ref,{server:sdk2.serverTimestamp})));
  assert.equal(y.hook.diagnostic().unsafe,true);
  assert.ok(y.hook.diagnostic().closure.includes('ROLLBACK_VALUE_CONTRACT_DENIED'));
});
test('constructor reentry caught internally still poisons the outer snapshot',()=>{
  let contract,attack=false;
  class Timestamp{
    constructor(seconds,nanoseconds){this._seconds=seconds;this._nanoseconds=nanoseconds;
      if(attack)try{contract.snapshotValue({n:1});}catch{}}
  }
  class Server{}class Delete{}
  contract=createDocumentTransactionValueContract({Timestamp,serverTimestamp:new Server(),deleteSentinel:new Delete()});
  const input=new Timestamp(1,2);attack=true;assert.throws(()=>contract.snapshotValue({time:input}));
  assert.equal(contract.diagnostic().unsafe,true);
});
test('rollback value-contract drift is not mislabeled as provider rejection',async()=>{
  const sdk=sdkValues(),primary=Error('PRIVATE_PRIMARY'),x=fixture({valueContract:sdk.contract,
    rollback:async()=>{sdk.Timestamp.prototype.toProto=()=>{};}});
  await assert.rejects(x.hook.run(async()=>{throw primary;}),error=>error===primary);
  assert.ok(x.hook.diagnostic().closure.includes('ROLLBACK_VALUE_CONTRACT_DENIED'));
  assert.equal(x.hook.diagnostic().closure.includes('ROLLBACK_REJECTED'),false);
});
test('retained exact SDK pins are mandatory; source/byte drift denied without evaluation',()=>{
  assert.match(reviewed.runOnceSource,/const result = await promise/);
  assert.match(reviewed.runOnceSource,/await this.commit\(\)/);
  assert.throws(()=>reviewTransactionHookSources({transaction:Buffer.concat([transaction,Buffer.from('\n')]),writeBatch}));
  assert.throws(()=>reviewTransactionHookSources({transaction,writeBatch:Buffer.from('wrong')}));
  for(const flag of ['nativeQualified','executionReady','ownershipCredit','cleanupReady'])assert.equal(reviewed[flag],false);
});
test('exact retained SDK value contract names canonical blockers without admitting class lookalikes',()=>{
  const contract=reviewTransactionValueSources({timestamp,fieldValue});
  assert.deepEqual(contract.requiredKinds,['Timestamp','ServerTimestampTransform','DeleteTransform']);
  assert.deepEqual(contract.timestampFields,['_seconds','_nanoseconds']);
  assert.match(timestamp.toString(),/this\._seconds = seconds/);assert.match(timestamp.toString(),/this\._nanoseconds = nanoseconds/);
  assert.match(fieldValue.toString(),/return DeleteTransform.DELETE_SENTINEL/);
  assert.match(fieldValue.toString(),/return ServerTimestampTransform.SERVER_TIMESTAMP_SENTINEL/);
  assert.throws(()=>reviewTransactionValueSources({timestamp:Buffer.from('changed'),fieldValue}));
  assert.throws(()=>reviewTransactionValueSources({timestamp,fieldValue:Buffer.from('changed')}));
  assert.equal(contract.executionReady,false);
});
test('actual retained callback method preserves receiver, chain and original callback result',async()=>{
  const x=fixture();const input={marker:'before',nested:{n:1}};
  assert.equal(await x.hook.run(async tx=>{assert.equal(tx,x.tx);assert.equal(tx.create(x.ref,input),tx);input.marker='after';return x.result;}),x.result);
  assert.equal(x.observed[0].writes[0].value.marker,'before');
  assert.equal(x.calls[0][2],x.observed[0].writes[0].value);
  assert.equal(x.hook.diagnostic().phase,'DONE');assert.equal(x.calls.filter(c=>c[0]==='commit').length,1);
});
test('merge set and object update preserve actual argument and chaining contracts',async()=>{
  for(const method of ['set','update']){
    const x=fixture();await x.hook.run(async tx=>{assert.equal(method==='set'?tx.set(x.ref,{n:1},{merge:true}):tx.update(x.ref,{n:1}),tx);});
    assert.equal(x.observed[0].writes[0].kind,method);assert.equal(x.observed[0].writes[0].merge,method==='set');
  }
});
test('zero-write callback is not a witnessed empty commit or creation success',async()=>{
  const binding=createDocumentFlowOperationBinding({ledger:{begin(){assert.fail('no ownership');},observe(){assert.fail('no ownership');},fail(){},
    diagnostic:()=>({seeded:true,unsafe:false,closed:false,busy:false,pending:0})},journal:{before(){assert.fail('no journal');},after(){}}});
  binding.attachWitness({begin(){},take:()=>null,cancel(){},diagnostic:()=>({phase:'IDLE',unsafe:false,sent:false,resolved:false})});
  const x=fixture({binding});await assert.rejects(x.hook.run(async()=>x.result),/P6_DOCUMENT_OPERATION_DENIED/);
  assert.equal(x.calls.filter(c=>c[0]==='commit').length,1,'native no-RPC return is not proof');
  assert.equal(binding.diagnostic().completed,0);
});
test('callback primary error identity survives separately recorded rollback rejection',async()=>{
  const primary=Error('PRIVATE_PRIMARY'),x=fixture({rollback:async()=>{throw Error('PRIVATE_ROLLBACK');}});
  await assert.rejects(x.hook.run(async()=>{throw primary;}),error=>error===primary);
  assert.deepEqual(x.hook.diagnostic().closure,['ROLLBACK_TRANSPORT_UNQUALIFIED','ROLLBACK_REJECTED']);
  assert.doesNotMatch(JSON.stringify(x.hook.diagnostic()),/PRIVATE/);
});
test('commit primary error identity survives rollback and prevents retry',async()=>{
  const primary=Error('PRIVATE_COMMIT'),x=fixture({commit:async()=>{throw primary;}});
  await assert.rejects(x.hook.run(async tx=>tx.create(x.ref,{n:1})),error=>error===primary);
  await assert.rejects(x.hook.run(async()=>{}));assert.equal(x.hook.diagnostic().commitCalls,1);
});
test('unsupported converters and foreign references reject before native write/dispatch',async()=>{
  for(const reference of [()=>undefined,()=>({path:'x/y',defaultConverter:false}),()=>new Proxy({},{})]){
    const x=fixture({reference});await assert.rejects(x.hook.run(async tx=>tx.create(x.ref,{n:1})));
    assert.equal(x.calls.some(c=>c[0]==='create'||c[0]==='commit'),false);
  }
});
test('write shape, delete and field-path/precondition updates fail closed',async()=>{
  for(const action of [x=>x.tx.delete(x.ref),x=>x.tx.update(x.ref,'field',1),x=>x.tx.update(x.ref,{n:1},{exists:true}),
    x=>x.tx.set(x.ref,{n:1},{mergeFields:['n']})]){
    const x=fixture();await assert.rejects(x.hook.run(async()=>action(x)));assert.equal(x.observed.length,0);
  }
});
test('duplicate paths cannot acquire a second intent or dispatch',async()=>{
  const x=fixture();await assert.rejects(x.hook.run(async tx=>{tx.create(x.ref,{n:1});try{tx.set(x.ref,{n:2});}catch{};}));
  assert.equal(x.calls.filter(c=>c[0]==='create').length,1);assert.equal(x.observed.length,0);
});
test('snapshot callback reentry/close poisons outer admission before native write',async()=>{
  const x=fixture({snapshotPort:(v,hook)=>{hook.close();return snapshot(v);}});
  await assert.rejects(x.hook.run(async tx=>tx.create(x.ref,{n:1})));
  assert.equal(x.calls.some(c=>c[0]==='create'),false);
});
test('getter/proxy/mutable/unknown SDK snapshot graphs reject before native conversion',async()=>{
  let getters=0;
  const getter={};Object.defineProperty(getter,'n',{enumerable:true,get(){getters++;return 1;}});Object.freeze(getter);
  class UnknownSdkValue{}
  for(const value of [getter,Object.freeze({nested:{n:1}}),Object.freeze({nested:new Proxy({},{})}),
    Object.freeze({native:Object.freeze(new UnknownSdkValue())})]){
    const x=fixture({snapshotPort:()=>value});await assert.rejects(x.hook.run(async tx=>tx.create(x.ref,{n:1})));
    assert.equal(x.calls.some(c=>c[0]==='create'),false);
  }
  assert.equal(getters,0);
});
test('foreign receivers and premature commits reject before native commit',async()=>{
  const x=fixture();await assert.rejects(x.hook.run(async tx=>{try{tx.create.call({},x.ref,{n:1});}catch{}}));assert.equal(x.observed.length,0);
  const y=fixture();await assert.rejects(y.hook.run(async tx=>{await tx.commit();}));assert.equal(y.observed.length,0);
});
test('callback cannot invoke rollback transport directly',async()=>{
  const x=fixture();await assert.rejects(x.hook.run(async tx=>{await tx.rollback();}));
  assert.equal(x.calls.filter(c=>c[0]==='rollback').length,1,'only SDK failure rollback is forwarded');
  assert.equal(x.observed.length,0);
});
test('missing or duplicate operation action cannot produce a native commit success',async()=>{
  const missing=fixture({binding:{async run(){}}});
  await assert.rejects(missing.hook.run(async tx=>tx.create(missing.ref,{n:1})));
  assert.equal(missing.calls.some(c=>c[0]==='commit'),false);
  const duplicate=fixture({binding:{async run(input){await input.action();await input.action();}}});
  await assert.rejects(duplicate.hook.run(async tx=>tx.create(duplicate.ref,{n:1})));
  assert.equal(duplicate.calls.filter(c=>c[0]==='commit').length,1);
});
test('unawaited late writes fail after callback settlement and preserve uncertainty',async()=>{
  let late;const x=fixture({commit:async()=>{try{late();}catch{}}});
  await assert.rejects(x.hook.run(async tx=>{tx.create(x.ref,{n:1});late=()=>tx.set(x.ref,{n:2});}));
  assert.equal(x.hook.diagnostic().unsafe,true);assert.equal(x.calls.filter(c=>c[0]==='set').length,0);
});
test('a repeated callback attempt cannot acquire a second write/commit admission',async()=>{
  const x=fixture({runOncePort:async function(callback){
    const first=callback(this);try{return await callback(this);}finally{await first.catch(()=>{});}
  }});
  await assert.rejects(x.hook.run(async tx=>tx.create(x.ref,{n:1})));
  assert.equal(x.calls.filter(c=>c[0]==='create').length,1);assert.equal(x.observed.length,0);
});
test('close during an outstanding commit rejects late success and preserves closure uncertainty',async()=>{
  let release,started;const ready=new Promise(resolve=>{started=resolve;}),wait=new Promise(resolve=>{release=resolve;});
  const x=fixture({commit:async()=>{started();await wait;}});
  const run=x.hook.run(async tx=>tx.create(x.ref,{n:1}));await ready;x.hook.close();release();
  await assert.rejects(run);assert.equal(x.hook.diagnostic().unsafe,true);
  assert.ok(x.hook.diagnostic().closure.includes('CLOSE_UNSETTLED'));
});
test('no synchronous/non-Promise callback is mistaken for SDK callback success',async()=>{
  const x=fixture();await assert.rejects(x.hook.run(()=>1));assert.equal(x.observed.length,0);
});
test('own Promise then override cannot advance commit before genuine settlement',async()=>{
  let release;const pending=new Promise(resolve=>{release=resolve;}),x=fixture();
  pending.then=function(onFulfilled){return Promise.resolve(onFulfilled('forged'));};
  const run=x.hook.run(tx=>{tx.create(x.ref,{n:1});return pending;});
  await Promise.resolve();await Promise.resolve();
  assert.equal(x.observed.length,0,'still pending: no commit admission');
  release(x.result);assert.equal(await run,x.result);
});
test('own Promise then getter is never invoked by instrumentation',async()=>{
  const x=fixture();let getters=0;const pending=Promise.resolve(x.result);
  Object.defineProperty(pending,'then',{get(){getters++;throw Error('PRIVATE_THEN');}});
  assert.equal(await x.hook.run(tx=>{tx.create(x.ref,{n:1});return pending;}),x.result);
  assert.equal(getters,0);
});
test('instance collisions are refused, prototypes and other instances stay unchanged',()=>{
  const x=fixture(),other={};assert.equal(Object.getPrototypeOf(x.tx),Object.prototype);assert.equal(other.create,undefined);
  assert.throws(()=>createDocumentTransactionHook({transaction:x.tx,methods:x.methods,binding:{run(){}},resolveReference(){},snapshotValue:snapshot,admit:()=>true}));
});
test('real existing operation binding rejects callback-without-commit evidence',async()=>{
  let poisoned=0;
  const binding=createDocumentFlowOperationBinding({ledger:{begin(){return {};},observe(){},fail(){poisoned++;},
    diagnostic:()=>({seeded:true,unsafe:false,closed:false,busy:false,pending:0})},journal:{before(){},after(){}}});
  // This intentionally has no native request/receipt; the ACTUAL controller
  // must reject it. A successful injected action is never sufficient evidence.
  binding.attachWitness({begin(){},take:()=>null,cancel(){},diagnostic:()=>({phase:'IDLE',unsafe:false,sent:false,resolved:false})});
  const x=fixture({binding});await assert.rejects(x.hook.run(async tx=>tx.create(x.ref,{n:1})));
  assert.equal(poisoned,1);assert.equal(x.hook.diagnostic().unsafe,true);
});

async function actualOperationFixture(sdk=null){
  // Reuse the existing fixture FUNCTION ONLY. No existing test is imported or
  // executed. This avoids another DB/witness framework or duplicate matrix.
  let old=fs.readFileSync(new URL('./package6-document-flow-runtime-operation-binding.test.mjs',import.meta.url),'utf8');
  if(sdk){
    const stamp='class Stamp{constructor(seconds,nanoseconds=0){this.seconds=seconds;this.nanoseconds=nanoseconds;}}';
    const values='const SERVER=Object.freeze({modelServerTimestamp:true}),DEL=Object.freeze({modelDelete:true});';
    assert.equal(old.split(stamp).length,2);assert.equal(old.split(values).length,2);
    old=old.replace(stamp,'const Stamp=TimestampClass;').replace(values,'const SERVER=ServerPort,DEL=DeletePort;');
  }
  const start=old.indexOf('const hash=v=>'),end=old.indexOf("\ntest('composes exact corrected ledger");
  assert.ok(start>0&&end>start);
  const ledgerSource=buildDocumentFlowLedgerAdaptationSource().source;
  const createLedger=new Function('assert','isDeepStrictEqual','types','requireDocumentFlowJourneyPlan','exactDocumentFlowRecord','planUploadFlowExpectedRecord',
    ledgerSource.replace(/^import .*;\r?\n/gm,'').replace(/^export /gm,'')+';return createDocumentFlowRuntimeLedger;')
    (assert,isDeepStrictEqual,types,requireDocumentFlowJourneyPlan,exactDocumentFlowRecord,planUploadFlowExpectedRecord);
  const witnessSource=buildDocumentFlowWitnessSource().source;
  const install=new Function('assert','captureDocumentCommitRequest','captureDocumentCommitResponse','documentCommitJournalReturn',
    witnessSource.replace("import assert from 'node:assert/strict';",'').replace(/^export /gm,'')+';return installDocumentFlowCommitWitness;')
    (assert,captureDocumentCommitRequest,captureDocumentCommitResponse,documentCommitJournalReturn);
  const sharedLedger=ports=>createLedger(sdk?{...ports,isTimestamp:sdk.contract.isTimestamp,readTimestamp:sdk.contract.readTimestamp,
    isServerTimestamp:sdk.contract.isServerTimestamp,isDelete:sdk.contract.isDelete}:ports);
  const oldFixture=new Function('assert','createHash','prepareDocumentFlowJourneyPlan','createDocumentFlowJourneyJournal','createLedger','createBinding','install',
    'TimestampClass','ServerPort','DeletePort',old.slice(start,end)+';return fixture;')
    (assert,createHash,prepareDocumentFlowJourneyPlan,createDocumentFlowJourneyJournal,sharedLedger,createDocumentFlowOperationBinding,install,
      sdk?.Timestamp,sdk?.serverTimestamp,sdk?.deleteSentinel);
  return oldFixture();
}
test('composes retained callback with actual existing ledger, witness and durable-journal model',async()=>{
  const base=await actualOperationFixture();const change=base.row();
  const x=fixture({binding:base.binding,reference:()=>({path:change.path,defaultConverter:true}),snapshotPort:v=>Object.freeze({...v}),
    commit:async(tx,calls)=>{const value=calls.find(c=>c[0]==='update')[2];await base.db.request('commit',base.request([{...change,value}]));}});
  assert.equal(await x.hook.run(async tx=>{tx.update(x.ref,change.value);return x.result;}),x.result);
  assert.equal(base.ledger.diagnostic().applicationWrites,1);assert.equal(base.journal.diagnostic().pending,0);
  assert.equal(base.rpcs(),1);assert.equal(base.binding.diagnostic().completed,1);
  for(const flag of ['nativeQualified','executionReady','ownershipCredit','cleanupReady'])assert.equal(x.hook.diagnostic()[flag],false);
});
test('fresh witnessed zero-write request settles without new journal or ownership credit',async()=>{
  const base=await actualOperationFixture(),x=fixture({binding:base.binding,commit:async()=>base.db.request('commit',base.request([]))});
  assert.equal(await x.hook.run(async()=>x.result),x.result);
  assert.equal(base.binding.diagnostic().completed,1);assert.equal(base.ledger.diagnostic().applicationWrites,0);
  assert.equal(base.journal.diagnostic().plannedWrites,0);assert.equal(base.rpcs(),1);
});
test('shared SDK value snapshots compose with actual ledger/witness/journal for Timestamp and both sentinels',async()=>{
  const sdk=sdkValues(),base=await actualOperationFixture(sdk);
  const change=base.row(undefined,{when:new sdk.Timestamp(11,222),changedAt:sdk.serverTimestamp,removed:sdk.deleteSentinel});
  const x=fixture({binding:base.binding,valueContract:sdk.contract,reference:()=>({path:change.path,defaultConverter:true}),
    commit:async(tx,calls)=>{const value=calls.find(c=>c[0]==='update')[2];await base.db.request('commit',base.request([{...change,value}]));}});
  assert.equal(await x.hook.run(async tx=>{tx.update(x.ref,change.value);return x.result;}),x.result);
  assert.equal(base.ledger.diagnostic().applicationWrites,1);assert.equal(base.journal.diagnostic().pending,0);
  assert.equal(base.binding.diagnostic().completed,1);assert.equal(base.rpcs(),1);assert.equal(sdk.toProtoCalls(),0);
});
test('public callback capture composes once with retained native method and actual binding/ledger/journal',async()=>{
  const sdk=sdkValues(),base=await actualOperationFixture(sdk);
  const change=base.row(undefined,{when:new sdk.Timestamp(7,8),changedAt:sdk.serverTimestamp});let runs=0;
  const x=fixture({binding:base.binding,valueContract:sdk.contract,reference:()=>({path:change.path,defaultConverter:true}),
    runOncePort:async function(callback){runs++;return Reflect.apply(runOnce,this,[callback]);},
    commit:async(tx,calls)=>{const value=calls.find(c=>c[0]==='update')[2];await base.db.request('commit',base.request([{...change,value}]));}});
  // Model public native entry owns its one runOnce invocation. capture never
  // invokes it a second time; no private Transaction constructor is evaluated.
  const result=await Reflect.apply(x.methods.runTransactionOnce,x.tx,[actual=>x.hook.capture(async tx=>{
    assert.equal(tx,actual);tx.update(x.ref,change.value);return x.result;
  },actual)]);
  assert.equal(x.hook.settle(result),x.result);assert.equal(runs,1);assert.equal(base.rpcs(),1);
  assert.equal(base.ledger.diagnostic().applicationWrites,1);assert.equal(x.hook.diagnostic().entry,'CAPTURE');
  assert.throws(()=>x.hook.settle(result));await assert.rejects(x.hook.run(async()=>x.result));
});
test('captured native callback primary rejection remains original with separate rollback closure',async()=>{
  const primary=Error('PRIVATE_CAPTURE'),x=fixture({rollback:async()=>{throw Error('PRIVATE_ROLLBACK');}});
  await assert.rejects(Reflect.apply(x.methods.runTransactionOnce,x.tx,[actual=>x.hook.capture(async()=>{throw primary;},actual)]),error=>error===primary);
  assert.deepEqual(x.hook.diagnostic().closure,['ROLLBACK_TRANSPORT_UNQUALIFIED','ROLLBACK_REJECTED']);
  assert.throws(()=>x.hook.settle(x.result));assert.equal(x.hook.diagnostic().unsafe,true);
});

test('value descriptor drift before public settle leaves hook diagnostically unsafe',async()=>{
  const sdk=sdkValues(),x=fixture({valueContract:sdk.contract});
  const result=await Reflect.apply(x.methods.runTransactionOnce,x.tx,[actual=>x.hook.capture(async tx=>{
    tx.create(x.ref,{server:sdk.serverTimestamp});return x.result;
  },actual)]);
  sdk.Timestamp.prototype.toProto=()=>{};
  assert.throws(()=>x.hook.settle(result));
  assert.equal(x.hook.diagnostic().unsafe,true);
});
