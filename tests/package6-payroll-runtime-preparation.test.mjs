import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {payrollRuntimeFixture,requirePayrollRuntimeScope,createPayrollRuntimeLedger,createPayrollOwnershipJournal,runPayrollRuntimeLifecycle,P6_FLOW_PROJECT} from './security-emulator/package6-payroll-runtime-fixture.mjs';
import {classifyP6Flow,P6_FLOW_MARKERS,P6_CREATION_MARKERS} from '../tools/package6-payroll-flow-evidence.mjs';
import {buildPayrollFlowSource,loadPayrollFlowSource} from '../tools/package6-payroll-flow-source.mjs';
import {installPayrollCommitWitness,withPayrollWitness,safePayrollErrorCode,safePayrollErrorFrame,checkPayrollCommitResponse} from './security-emulator/package6-payroll-commit-witness.mjs';
const fixture=options=>payrollRuntimeFixture('p6flow-'+'a'.repeat(32),options);
class Stamp{constructor(seconds,nanoseconds){this.seconds=seconds;this.nanoseconds=nanoseconds;}toDate(){return new Date(this.seconds*1000+Math.floor(this.nanoseconds/1000000));}}
const sentinel={$sentinel:true};
const copy=v=>v instanceof Stamp?new Stamp(v.seconds,v.nanoseconds):Array.isArray(v)?v.map(copy):v&&typeof v==='object'?Object.fromEntries(Object.entries(v).map(([k,r])=>[k,copy(r)])):v;
function ports(onAdmitPath,fixtureOptions){
  const rows=new Map(),versions=new Map(),deletes=[];let revision=0,beforeDelete=null,receipt=null;
  const witness={begin:()=>{receipt=null;},take:()=>copy(receipt),cancel:()=>{receipt=null;}};
  const apply=staged=>{const time=new Stamp(1000,++revision*1000000),stamp=new Stamp(1000,revision*1000000+123000),writes=[];
    for(const [kind,path,v]of staged){if(kind==='create')assert.ok(!rows.has(path));const transforms=[];
    const resolve=(x,prior,field='')=>{if(x instanceof Stamp)return x;if(x?.$sentinel){transforms.push({field,kind:'serverTime',value:copy(time)});return copy(time);}if(x?.$inc){const value=(prior||0)+1;transforms.push({field,kind:'increment',value});return value;}
      return Array.isArray(x)?x.map((r,i)=>resolve(r,prior?.[i],field+'.'+i)):x&&typeof x==='object'?Object.fromEntries(Object.entries(x).map(([k,r])=>[k,resolve(r,prior?.[k],field?field+'.'+k:k)])):x;};
    rows.set(path,kind==='update'?{...rows.get(path),...resolve(v,rows.get(path))}:resolve(v,rows.get(path)));versions.set(path,stamp);writes.push({path,updateTime:copy(stamp),transforms});}
    receipt={commitTime:copy(stamp),writes};};
  const doc=path=>({path,id:path.split('/').at(-1),get:async()=>({exists:rows.has(path),data:()=>copy(rows.get(path)),updateTime:copy(versions.get(path))}),set:async value=>apply([['set',path,value]]),delete:async({lastUpdateTime})=>{if(beforeDelete)beforeDelete(path);assert.deepEqual(lastUpdateTime,versions.get(path));rows.delete(path);deletes.push(path);}});
  const db={doc,getAll:async(...refs)=>Promise.all(refs.map(r=>r.get())),batch:()=>{const staged=[];return {create:(r,v)=>staged.push(['create',r.path,v]),commit:async()=>apply(staged)};},runTransaction:async callback=>{const staged=[],result=await callback({get:r=>r.get(),create:(r,v)=>staged.push(['create',r.path,v]),update:(r,v)=>staged.push(['update',r.path,v]),set:(r,v)=>staged.push(['set',r.path,v])});apply(staged);return result;}};
  const f=fixture(fixtureOptions),ledger=createPayrollRuntimeLedger({fixture:f,db,witness,isServerTimestamp:v=>v===sentinel,isIncrement:v=>v?.$inc===true,isTimestamp:v=>v instanceof Stamp,readTimestamp:v=>({seconds:v.seconds,nanoseconds:v.nanoseconds}),earliestMillis:900000,onAdmitPath});
  return {f,ledger,rows,versions,deletes,db,witness,onDelete:fn=>beforeDelete=fn,receipt:()=>receipt};
}

function observedPorts({fromProto=p=>new Stamp(p.seconds,p.nanos??0),reply,onRequest=()=>{}}={}){
  const name='projects/'+P6_FLOW_PROJECT+'/databases/(default)',path='dailyAccessSessions/synthetic';
  const request={database:name,writes:[{update:{name:name+'/documents/'+path,fields:{private:'PRIVATE'}},updateTransforms:[{fieldPath:'createdAt',setToServerValue:'REQUEST_TIME'}]}]};
  const response={commitTime:{seconds:1000,nanos:100123000},writeResults:[{updateTime:{seconds:1000,nanos:100123000},transformResults:[{timestampValue:{seconds:1000,nanos:100000000}}]}]};
  const calls=[];class Db{async request(...args){calls.push(args);await onRequest();return reply?reply(response):response;}}
  const db=new Db(),observer=installPayrollCommitWitness(db,{allowed:p=>p===path,fromProto});
  return {request,response,db,observer,calls,path};
}

test('zero-write SDK completion may omit time but supplies no ownership receipt and cannot supply write results',async()=>{
  for(const reply of [()=>({}),()=>({writeResults:[]}),()=>({commitTime:null,writeResults:[]})]){
    const p=observedPorts({reply});p.request.writes=[];p.request.transaction=Buffer.from('SYNTHETIC');p.observer.begin();
    const response=await p.db.request('commit',p.request);assert.equal(typeof response,'object');assert.equal(p.observer.take(),null);
    assert.deepEqual(p.observer.diagnostic().association,{scope:1,request:1,requestWrites:0,transaction:true});p.observer.cancel();
  }
  for(const reply of [r=>r,()=>({writeResults:{}}),()=>({write_results:[{private:'PRIVATE'}]}),...[false,true,0,'',[]].map(commitTime=>()=>({commitTime}))]){
    const p=observedPorts({reply});p.request.writes=[];p.observer.begin();await assert.rejects(p.db.request('commit',p.request));assert.equal(p.observer.take(),null);p.observer.cancel();
  }
});

test('writing responses still require time and exact results while preserving request response association across scopes',async()=>{
  for(const reply of [()=>({}),r=>({...r,commitTime:null}),r=>({...r,writeResults:[]})]){
    const p=observedPorts({reply});p.observer.begin();await assert.rejects(p.db.request('commit',p.request));
    assert.equal(p.observer.diagnostic().association.requestWrites,1);assert.equal(p.observer.take(),null);p.observer.cancel();
  }
  const p=observedPorts();p.observer.begin();await p.db.request('commit',p.request);const receipt=p.observer.take();assert.equal(receipt.writes[0].path,p.path);p.observer.cancel();
  p.request.writes=[];p.response.writeResults=[];delete p.response.commitTime;p.observer.begin();await p.db.request('commit',p.request);
  assert.equal(p.observer.take(),null);assert.deepEqual(p.observer.diagnostic().association,{scope:2,request:2,requestWrites:0,transaction:false});p.observer.cancel();
});

test('empty commit response cannot bind staged creation or turn an unrelated receipt into creation ownership',async()=>{
  const f=fixture({creationOnly:true});let ledger,requests=0;
  class Db{
    doc(path){return {path};}
    async request(){requests++;return {};}
    async runTransaction(cb){const result=await cb({create:()=>{}});await this.request('commit',{database:'projects/'+P6_FLOW_PROJECT+'/databases/(default)',writes:[],transaction:Buffer.from('SYNTHETIC')});return result;}
  }
  const db=new Db(),witness=installPayrollCommitWitness(db,{allowed:()=>true,fromProto:()=>assert.fail('No timestamp can be fabricated')});
  ledger=createPayrollRuntimeLedger({fixture:f,db,witness,isServerTimestamp:()=>false,isIncrement:()=>false,isTimestamp:()=>false,readTimestamp:()=>assert.fail(),earliestMillis:0});
  await assert.rejects(ledger.capture.runTransaction(async tx=>{tx.create(ledger.capture.doc(f.fixedPaths[8]),{fixture:'private-master'});return {status:'crew-created'};}));
  assert.equal(ledger.writes(),0);assert.deepEqual(ledger.diagnostic(),{slot:0,check:'COMMIT_RECEIPT'});assert.equal(requests,1);
});

test('ordered result mapping uses captured request paths and sanitized association counts without logging private values',async()=>{
  const database='projects/'+P6_FLOW_PROJECT+'/databases/(default)',paths=['dailyAccessSessions/synthetic','sensitivePayrollForms/synthetic'];
  const request={database,writes:paths.map(path=>({update:{name:database+'/documents/'+path}}))};
  const response={commitTime:{seconds:1000,nanos:2},writeResults:[{updateTime:{seconds:1000,nanos:1}},{updateTime:{seconds:1000,nanos:2}}]};
  class Db{async request(){request.writes=[];return response;}}
  const db=new Db(),witness=installPayrollCommitWitness(db,{allowed:p=>paths.includes(p),fromProto:t=>new Stamp(t.seconds,t.nanos)});witness.begin();
  assert.equal(await db.request('commit',request),response);const receipt=witness.take();assert.deepEqual(receipt.writes.map(w=>[w.path,w.updateTime.nanoseconds]),[[paths[0],1],[paths[1],2]]);assert.equal(witness.diagnostic().association.requestWrites,2);witness.cancel();
  const p=observedPorts({reply:()=>({})});p.observer.begin();let primary;try{await p.db.request('commit',p.request);}catch(error){primary=error;}p.observer.cancel();
  await assert.rejects(runPayrollRuntimeLifecycle({run:async()=>{throw primary;},cleanup:async()=>{},terminate:async()=>{},deleteApp:async()=>{},observerDiagnostic:p.observer.diagnostic}),error=>{
    assert.match(error.message,/RESPONSE_COMMIT_TIME_ASSERTION.*_SCOPE_1_REQ_1_WRITES_1_TX_0/);assert.doesNotMatch(error.message,/PRIVATE|dailyAccessSessions|sensitivePayrollForms|SYNTHETIC/);return true;
  });
});

test('every initial response assertion including inactive scope has a distinct exercised sanitized lifecycle code',async()=>{
  const valid=()=>({commitTime:{seconds:1000},writeResults:[{}]});
  const cases=[
    ['RESPONSE_OBJECT',null,true,0,1],['RESPONSE_ACTIVE',valid(),false,0,1],['RESPONSE_UNIQUE',valid(),true,1,1],
    ['RESPONSE_COMMIT_TIME',{writeResults:[{}]},true,0,1],['RESPONSE_RESULTS_ARRAY',{...valid(),writeResults:{}},true,0,1],
    ['RESPONSE_RESULTS_COUNT',{...valid(),writeResults:[]},true,0,1]
  ];
  for(const [expected,response,active,captured,count]of cases){let phase,primary;
    try{checkPayrollCommitResponse(response,active,captured,count,p=>{phase=p;});}catch(error){primary=error;}
    assert.ok(primary);assert.equal(primary.code,'ERR_ASSERTION');assert.equal(phase,expected);
    await assert.rejects(runPayrollRuntimeLifecycle({run:async()=>{throw primary;},cleanup:async()=>{},terminate:async()=>{},deleteApp:async()=>{},observerDiagnostic:()=>({phase,code:'ASSERTION',sent:true,resolved:true,write:-1,transform:-1})}),error=>{
      assert.ok(error.message.includes('P6_FLOW_OBSERVER_'+expected+'_ASSERTION_SENT_1_RESOLVED_1'));
      assert.doesNotMatch(error.message,/writeResults|commitTime|seconds/);return true;
    });
  }
  const response=valid(),stages=[];assert.equal(checkPayrollCommitResponse(response,true,0,1,p=>stages.push(p)),response.writeResults);
  assert.deepEqual(stages,cases.map(c=>c[0]));
});

test('initial response checks retain the pinned SDK unwrapped camelCase format and reject malformed shapes specifically',async()=>{
  const cases=[
    [()=>null,'RESPONSE_OBJECT'],[()=>undefined,'RESPONSE_OBJECT'],[r=>[r],'RESPONSE_OBJECT'],[()=> 'PRIVATE','RESPONSE_OBJECT'],
    [()=>({write_results:[],commit_time:{seconds:1000}}),'RESPONSE_COMMIT_TIME'],
    [r=>({...r,commitTime:null}),'RESPONSE_COMMIT_TIME'],[r=>({...r,commitTime:undefined}),'RESPONSE_COMMIT_TIME'],
    [r=>({...r,writeResults:{length:1}}),'RESPONSE_RESULTS_ARRAY'],[r=>({...r,writeResults:'PRIVATE'}),'RESPONSE_RESULTS_ARRAY'],
    [r=>({...r,writeResults:undefined}),'RESPONSE_RESULTS_COUNT'],[r=>({...r,writeResults:null}),'RESPONSE_RESULTS_COUNT'],
    [r=>({...r,writeResults:[]}),'RESPONSE_RESULTS_COUNT'],[r=>({...r,writeResults:[...r.writeResults,...r.writeResults]}),'RESPONSE_RESULTS_COUNT']
  ];
  for(const [reply,phase]of cases){const p=observedPorts({reply});p.observer.begin();await assert.rejects(p.db.request('commit',p.request));
    const d=p.observer.diagnostic();assert.equal(d.phase,phase);assert.equal(d.code,'ASSERTION');assert.equal(d.sent,true);assert.equal(d.resolved,true);assert.equal(p.calls.length,1);assert.equal(p.observer.take(),null);p.observer.cancel();assert.doesNotMatch(JSON.stringify(d),/PRIVATE|writeResults|commitTime/);
  }
  const p=observedPorts();p.observer.begin();assert.equal(await p.db.request('commit',p.request),p.response);assert.equal(p.observer.diagnostic().phase,'RETURNED');assert.equal(p.observer.take().writes.length,1);p.observer.cancel();
});

test('initial response checks distinguish repeated response and refuse pending scope closure',async()=>{
  let p;p=observedPorts({onRequest:()=>{assert.throws(()=>p.observer.take());assert.throws(()=>p.observer.cancel());assert.throws(()=>p.observer.begin()); // pending RPC cannot be closed or replaced
  }});p.observer.begin();await p.db.request('commit',p.request);const accepted=p.observer.take();assert.ok(accepted);p.observer.cancel();
  // Reentry into a completed scope is a distinct duplicate, not a shape error.
  const duplicate=observedPorts();duplicate.observer.begin();await duplicate.db.request('commit',duplicate.request);
  await assert.rejects(duplicate.db.request('commit',duplicate.request));assert.equal(duplicate.observer.diagnostic().phase,'RESPONSE_UNIQUE');assert.equal(duplicate.observer.take().writes.length,1);duplicate.observer.cancel();
  // take() sets active=false only after its pending assertion; a real pending
  // scope cannot be cancelled/closed through this reviewed observer API.
  assert.ok(accepted);assert.equal(p.calls.length,1);
});

test('initial response diagnostics preserve zero-write defaults without admitting duplicate request paths',async()=>{
  for(const omit of [false,true]){const p=observedPorts();p.request.writes=[];if(omit)delete p.response.writeResults;else p.response.writeResults=[];
    p.observer.begin();assert.equal(await p.db.request('commit',p.request),p.response);assert.equal(p.observer.take(),null);p.observer.cancel();
  }
  const p=observedPorts();p.request.writes.push({...p.request.writes[0],updateTransforms:[]});
  // Duplicate paths still refuse before RPC, regardless of valid response shape.
  p.observer.begin();await assert.rejects(p.db.request('commit',p.request));assert.equal(p.calls.length,0);assert.equal(p.observer.diagnostic().phase,'PATH');p.observer.cancel();
});

test('initial response classification survives lifecycle redaction and preserves separate cleanup failure',async()=>{
  const p=observedPorts({reply:r=>({...r,writeResults:[]})});p.observer.begin();let primary;
  try{await p.db.request('commit',p.request);}catch(error){primary=error;}p.observer.cancel();assert.ok(primary);
  await assert.rejects(runPayrollRuntimeLifecycle({run:async()=>{throw primary;},cleanup:async()=>{throw Error('PRIVATE');},terminate:async()=>{},deleteApp:async()=>{},observerDiagnostic:p.observer.diagnostic}),e=>{
    assert.match(e.message,/PRIMARY_ASSERTION;P6_FLOW_CLEANUP_FAILED;P6_FLOW_OBSERVER_RESPONSE_RESULTS_COUNT_ASSERTION_SENT_1_RESOLVED_1/);assert.doesNotMatch(e.message,/PRIVATE/);return true;
  });
});

test('witness scope preserves application result and receipt identities with exactly one begin action take and close',async()=>{
  for(const result of [{status:'synthetic-success'},undefined,null,false,0,'']){
    const receipt={writes:[]},calls=[];const witness={begin:()=>calls.push('begin'),take:()=>{calls.push('take');return receipt;},cancel:()=>calls.push('cancel')};
    const settled=await withPayrollWitness(witness,async()=>{calls.push('action');return result;},()=>assert.fail('no failure'));
    assert.equal(settled.result,result);assert.equal(settled.receipt,receipt);assert.deepEqual(calls,['begin','action','take','cancel']);
  }
});

test('witness scope retains original transaction or take rejection when close also fails and never returns false success',async()=>{
  const primary=Object.assign(Error('PRIVATE primary'),{code:7}),close=TypeError('PRIVATE close');
  for(const phase of ['ACTION','TAKE']){
    const notes=[];const witness={begin:()=>{},take:()=>{if(phase==='TAKE')throw primary;return {};},cancel:()=>{throw close;}};
    await assert.rejects(withPayrollWitness(witness,async()=>{if(phase==='ACTION')throw primary;return 'not returned';},row=>notes.push(row)),e=>e===primary);
    assert.deepEqual(notes.map(({phase,code})=>({phase,code})),[{phase,code:'GRPC_7'},{phase:'CANCEL',code:'TYPE_ERROR'}]);
  }
  await assert.rejects(withPayrollWitness({begin:()=>{},take:()=>({}),cancel:()=>{throw close;}},async()=>({status:'must not return'}),()=>{}),e=>e===close);
  let called=false;await assert.rejects(withPayrollWitness({begin:()=>{throw primary;},take:()=>{},cancel:()=>{called=true;}},async()=>{called=true;},()=>{}),e=>e===primary);assert.equal(called,false);
});

test('observer diagnostics distinguish request refusal RPC rejection and invalid resolved receipts without replacing RPC rejection',async()=>{
  const before=observedPorts();before.observer.begin();before.request.database='wrong';await assert.rejects(before.db.request('commit',before.request));
  assert.deepEqual({...before.observer.diagnostic(),frame:null},{phase:'DATABASE',code:'ASSERTION',sent:false,resolved:false,write:-1,transform:-1,association:null,frame:null});before.observer.cancel();
  const primary=Object.assign(Error('PRIVATE provider'),{code:7}),calls=[];class RejectDb{async request(...args){calls.push(args);throw primary;}}
  const db=new RejectDb(),observer=installPayrollCommitWitness(db,{allowed:()=>true,fromProto:p=>p}),p=observedPorts();observer.begin();
  await assert.rejects(db.request('commit',p.request),e=>e===primary);assert.equal(calls.length,1);assert.equal(observer.diagnostic().phase,'RPC');assert.equal(observer.diagnostic().code,'GRPC_7');assert.equal(observer.diagnostic().sent,true);assert.equal(observer.diagnostic().resolved,false);observer.cancel();assert.equal(observer.diagnostic().code,'GRPC_7');
  const after=observedPorts();after.observer.begin();after.response.writeResults[0].transformResults=[];await assert.rejects(after.db.request('commit',after.request));
  assert.equal(after.observer.diagnostic().phase,'WRITE_RESULT');assert.equal(after.observer.diagnostic().sent,true);assert.equal(after.observer.diagnostic().resolved,true);assert.equal(after.observer.diagnostic().code,'ASSERTION');assert.equal(after.calls.length,1);after.observer.cancel();
  const decode=observedPorts({fromProto:p=>{if(p.nanos===100000000)throw TypeError('PRIVATE decoder');return new Stamp(p.seconds,p.nanos);}});decode.observer.begin();await assert.rejects(decode.db.request('commit',decode.request));
  assert.equal(decode.observer.diagnostic().phase,'TIMESTAMP');assert.equal(decode.observer.diagnostic().code,'TYPE_ERROR');assert.equal(decode.observer.diagnostic().sent,true);assert.equal(decode.observer.diagnostic().resolved,true);assert.equal(decode.calls.length,1);decode.observer.cancel();
});

test('safe diagnostics retain only whitelisted codes and reviewed frame tags never raw messages stacks or getters',()=>{
  const error=Object.assign(Error('PRIVATE header'),{code:7,stack:'Error: PRIVATE header\r\n    at sdk (C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-p8-sdk-audit-patch-probe-r01\\source\\node_modules\\.pnpm\\@google-cloud+firestore@9.3.1\\node_modules\\@google-cloud\\firestore\\build\\src\\transaction.js:400:9)\r\n    at private (C:\\PRIVATE\\secret.js:1:1)'});
  // Node22 uses a native stack accessor even after assignment. The diagnostic
  // deliberately reads DATA properties only and never invokes stack getters.
  Object.defineProperty(error,'stack',{value:'Error: PRIVATE header\r\n    at sdk (C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-p8-sdk-audit-patch-probe-r01\\source\\node_modules\\.pnpm\\@google-cloud+firestore@9.3.1\\node_modules\\@google-cloud\\firestore\\build\\src\\transaction.js:400:9)\r\n    at private (C:\\PRIVATE\\secret.js:1:1)',configurable:true});
  assert.equal(safePayrollErrorCode(error),'GRPC_7');assert.deepEqual(safePayrollErrorFrame(error),{tag:'SDK_TRANSACTION',line:400,column:9});
  assert.doesNotMatch(JSON.stringify(safePayrollErrorFrame(error)),/PRIVATE|JVPAN|Users|stack/);
  let touched=0;const hostile={get code(){touched++;throw Error();},get message(){touched++;throw Error();},get stack(){touched++;throw Error();}};
  assert.equal(safePayrollErrorCode(hostile),'UNKNOWN');assert.equal(safePayrollErrorFrame(hostile),null);assert.equal(touched,0);
  assert.equal(safePayrollErrorCode(TypeError('PRIVATE')),'TYPE_ERROR');assert.equal(safePayrollErrorFrame(Error('PRIVATE')),null);
});

test('ledger preserves successful callback return identity and rejects missing or malformed receipts before binding',async()=>{
  const p=ports();await p.ledger.seed();const result={status:'synthetic',nested:{value:1}};
  assert.equal(await p.ledger.capture.runTransaction(async()=>result),result);
  for(const receipt of [null,{}, {writes:[]}]){
    const q=ports();await q.ledger.seed();q.witness.take=()=>receipt;
    await assert.rejects(q.ledger.capture.runTransaction(async tx=>tx.create(q.ledger.capture.doc(q.f.fixedPaths[8]),{createdAt:sentinel})));
    assert.equal(q.ledger.writes(),8);await assert.rejects(q.ledger.cleanup());assert.equal(q.deletes.length,0);
  }
});

test('ledger preserves rejected transaction identity and refuses cleanup after uncertain witness close',async()=>{
  const p=ports();await p.ledger.seed();const primary=Object.assign(Error('PRIVATE transaction'),{code:7});
  p.db.runTransaction=async()=>{throw primary;};p.witness.cancel=()=>{throw TypeError('PRIVATE cancel');};
  await assert.rejects(p.ledger.capture.runTransaction(async()=>({not:'returned'})),e=>e===primary);
  assert.equal(p.ledger.nativeDiagnostic().code,'GRPC_7');assert.deepEqual(p.ledger.witnessDiagnostic().map(({phase,code})=>({phase,code})),[{phase:'ACTION',code:'GRPC_7'},{phase:'CANCEL',code:'TYPE_ERROR'}]);
  await assert.rejects(p.ledger.cleanup());assert.equal(p.deletes.length,0);assert.equal(p.rows.size,8);
});

test('completed callback does not mean the SDK or observer returned; pre-observer error remains identifiable',async()=>{
  const p=ports();let rpc=0;Object.setPrototypeOf(p.db,{request:async()=>{rpc++;throw Error('must not call');}});
  const observer=installPayrollCommitWitness(p.db,{allowed:()=>true,fromProto:v=>v});
  const ledger=createPayrollRuntimeLedger({fixture:p.f,db:p.db,witness:observer,isServerTimestamp:v=>v===sentinel,isIncrement:v=>v?.$inc===true,isTimestamp:v=>v instanceof Stamp,readTimestamp:v=>({seconds:v.seconds,nanoseconds:v.nanoseconds}),earliestMillis:900000});
  const primary=TypeError('PRIVATE serializer');p.db.runTransaction=async cb=>{await cb({});throw primary;};
  await assert.rejects(ledger.capture.runTransaction(async()=>({status:'callback-ready'})),e=>e===primary);
  assert.equal(ledger.nativeDiagnostic().phase,'RETURN');assert.equal(ledger.nativeDiagnostic().code,'TYPE_ERROR');assert.equal(ledger.observerDiagnostic().phase,'IDLE');assert.equal(rpc,0);
});

test('lifecycle emits sanitized observer and witness primary locations separately from cleanup failure',async()=>{
  const p=observedPorts();p.observer.begin();p.response.writeResults[0].transformResults=[];await assert.rejects(p.db.request('commit',p.request));p.observer.cancel();
  await assert.rejects(runPayrollRuntimeLifecycle({run:async()=>{throw Object.assign(Error('PRIVATE'),{code:'permission-denied'});},cleanup:async()=>{throw Error('PRIVATE cleanup');},terminate:async()=>{},deleteApp:async()=>{},observerDiagnostic:p.observer.diagnostic,witnessDiagnostic:()=>[{phase:'ACTION',code:'ASSERTION',frame:{tag:'P6_OBSERVER',line:50,column:9}}]}),error=>{
    assert.match(error.message,/PRIMARY_PERMISSION_DENIED.*CLEANUP_FAILED.*OBSERVER_WRITE_RESULT_ASSERTION_SENT_1_RESOLVED_1.*WITNESS_ACTION_ASSERTION_FRAME_P6_OBSERVER_L_50_C_9/);assert.doesNotMatch(error.message,/PRIVATE|Users|JVPAN/);return true;
  });
});

test('commit witness passively preserves the one RPC and captures exact transform value separately from write version',async()=>{
  const p=observedPorts();p.request.writes[0].updateTransforms.push({fieldPath:'count',increment:{integerValue:'1'}});p.response.writeResults[0].transformResults.push({integerValue:'1'});p.observer.begin();assert.equal(p.calls.length,0);const codes=[10];
  assert.equal(await p.db.request('commit',p.request,'tag',codes),p.response);assert.equal(p.calls.length,1);
  assert.equal(p.calls[0][1],p.request);assert.equal(p.calls[0][3],codes);
  const receipt=p.observer.take();assert.equal(receipt.writes[0].path,p.path);
  assert.deepEqual(receipt.writes[0].transforms[0].value,new Stamp(1000,100000000));assert.deepEqual(receipt.writes[0].updateTime,new Stamp(1000,100123000));
  assert.deepEqual(receipt.writes[0].transforms[1],{field:'count',kind:'increment',value:1});
  assert.doesNotMatch(JSON.stringify(receipt),/PRIVATE/);p.observer.cancel();assert.equal(p.calls.length,1);
});

test('commit witness refuses wrong database paths operations and unsupported transforms before any RPC',async()=>{
  for(const mutate of [p=>p.request.database='projects/live/databases/(default)',p=>p.request.writes[0].update.name+='-foreign',p=>p.request.writes[0].delete='unrelated',p=>p.request.writes.push(p.request.writes[0]),p=>p.request.writes[0].updateTransforms[0].setToServerValue='UNKNOWN',p=>p.request.writes[0].updateTransforms.push({...p.request.writes[0].updateTransforms[0]})]){
    const p=observedPorts();p.observer.begin();mutate(p);await assert.rejects(p.db.request('commit',p.request));assert.equal(p.calls.length,0);p.observer.cancel();
  }
});

test('commit witness refuses missing reordered transform results or multiple successful commits rather than inferring ownership',async()=>{
  for(const mutate of [p=>delete p.response.writeResults[0].updateTime,p=>p.response.writeResults=[],p=>p.response.writeResults={0:p.response.writeResults[0],length:1},p=>p.response.writeResults[0].transformResults=[],p=>p.response.writeResults[0].transformResults={0:p.response.writeResults[0].transformResults[0],length:1},p=>p.response.writeResults[0].transformResults=[{integerValue:'1'}]]){
    const p=observedPorts();p.observer.begin();mutate(p);await assert.rejects(p.db.request('commit',p.request));assert.equal(p.calls.length,1);p.observer.cancel();
  }
  const p=observedPorts();p.observer.begin();await p.db.request('commit',p.request);await assert.rejects(p.db.request('commit',p.request));p.observer.cancel();
  p.observer.begin();assert.equal(p.observer.take(),null);assert.equal(p.calls.length,2); // reset cannot replay the old receipt
  const reordered=observedPorts();reordered.request.writes[0].updateTransforms.push({fieldPath:'count',increment:{integerValue:'1'}});reordered.response.writeResults[0].transformResults.push({integerValue:'1'});reordered.response.writeResults[0].transformResults.reverse();
  reordered.observer.begin();await assert.rejects(reordered.db.request('commit',reordered.request));reordered.observer.cancel();
});

test('owned timestamp binding accepts distinct authoritative REQUEST_TIME and updateTime without rounding either',async()=>{
  const p=ports(undefined,{creationOnly:true});await p.ledger.seed();
  await p.ledger.capture.runTransaction(async tx=>tx.create(p.ledger.capture.doc(p.f.fixedPaths[8]),{createdAt:sentinel,literalTime:new Stamp(500,123456789)}));
  const row=p.rows.get(p.f.fixedPaths[8]);assert.equal(row.createdAt.nanoseconds,2000000);assert.equal(p.versions.get(p.f.fixedPaths[8]).nanoseconds,2123000);
  assert.equal(row.literalTime.nanoseconds,123456789);await p.ledger.validate();await p.ledger.cleanup();assert.equal(p.deletes.length,9);
});

test('owned binding refuses wrong receipt paths changed contents unexpected literal or transformed timestamps and versions with zero deletes',async()=>{
  for(const mutate of [
    p=>p.receipt().writes[0].path='unrelated/foreign',
    p=>p.receipt().writes=[],
    p=>p.rows.get(p.f.fixedPaths[8]).foreign=true,
    p=>p.rows.get(p.f.fixedPaths[8]).literalTime=new Stamp(500,123456788),
    p=>p.rows.get(p.f.fixedPaths[8]).createdAt=new Stamp(1000,2000001),
    p=>p.versions.set(p.f.fixedPaths[8],new Stamp(1000,2123001)),
    p=>p.receipt().writes[0].transforms=[],
    p=>p.receipt().writes[0].transforms.push({field:'unknown',kind:'serverTime',value:new Stamp(1000,2000000)}),
    p=>{p.rows.get(p.f.fixedPaths[8]).createdAt=new Stamp(0,0);p.receipt().writes[0].transforms[0].value=new Stamp(0,0);},
    p=>{const time=new Stamp(Math.floor(Date.now()/1000)+60,0);p.rows.get(p.f.fixedPaths[8]).createdAt=time;p.receipt().writes[0].transforms[0].value=copy(time);},
    p=>{const time=new Stamp(1000,1000000000);p.rows.get(p.f.fixedPaths[8]).createdAt=time;p.receipt().writes[0].transforms[0].value=copy(time);},
    p=>{p.rows.get(p.f.fixedPaths[9]).createdAt=new Stamp(1000,3000000);p.receipt().writes[1].transforms[0].value=new Stamp(1000,3000000);}
  ]){
    const p=ports(undefined,{creationOnly:true});await p.ledger.seed();const transact=p.db.runTransaction;
    p.db.runTransaction=async cb=>{const result=await transact(cb);mutate(p);return result;};
    await assert.rejects(p.ledger.capture.runTransaction(async tx=>{
      tx.create(p.ledger.capture.doc(p.f.fixedPaths[8]),{createdAt:sentinel,literalTime:new Stamp(500,123456789)});
      tx.create(p.ledger.capture.doc(p.f.fixedPaths[9]),{createdAt:sentinel});
    }));
    assert.equal(p.ledger.writes(),8);await assert.rejects(p.ledger.cleanup());assert.equal(p.deletes.length,0);
  }
});

test('unchanged document may retain its prior write version while a changed companion has the current version',async()=>{
  const p=ports(undefined,{creationOnly:true});await p.ledger.seed();const path=p.f.fixedPaths[0],prior=copy(p.versions.get(path)),transact=p.db.runTransaction;
  p.db.runTransaction=async cb=>{const result=await transact(cb);p.versions.set(path,prior);p.receipt().writes[0].updateTime=copy(prior);return result;};
  await p.ledger.capture.runTransaction(async tx=>{tx.set(p.ledger.capture.doc(path),p.f.seed.get(path));tx.create(p.ledger.capture.doc(p.f.fixedPaths[8]),{createdAt:sentinel});});
  await p.ledger.validate();await p.ledger.cleanup();assert.equal(p.deletes.length,9);
});

test('changed contents cannot reuse or regress the prior version even when readback matches the forged result',async()=>{
  for(const regress of [false,true]){
    const p=ports();await p.ledger.seed();const path=p.f.fixedPaths[0],prior=copy(p.versions.get(path)),transact=p.db.runTransaction;
    p.db.runTransaction=async cb=>{const result=await transact(cb);const bad=new Stamp(prior.seconds,prior.nanoseconds-(regress?1:0));p.versions.set(path,bad);p.receipt().writes[0].updateTime=copy(bad);return result;};
    await assert.rejects(p.ledger.capture.runTransaction(async tx=>tx.update(p.ledger.capture.doc(path),{changed:true})));await assert.rejects(p.ledger.cleanup());assert.equal(p.deletes.length,0);
  }
});

test('closed creation policy composes the actual commit observer and ownership ledger through synthetic RPC ports',async()=>{
  const p=ports(undefined,{creationOnly:true}),f=p.f,database='projects/'+P6_FLOW_PROJECT+'/databases/(default)';let ledger,calls=0;
  const proto=t=>({seconds:t.seconds,nanos:t.nanoseconds});
  class WireDb{
    doc(path){return p.db.doc(path);}getAll(...refs){return p.db.getAll(...refs);}
    async request(){calls++;const r=p.receipt();if(!r.writes.length)return {};return {commitTime:proto(r.commitTime),writeResults:r.writes.map(w=>({updateTime:proto(w.updateTime),transformResults:w.transforms.map(t=>t.kind==='serverTime'?{timestampValue:proto(t.value)}:{integerValue:String(t.value)})}))};}
    async publish(){const r=p.receipt();return this.request('commit',{database,writes:r.writes.map(w=>({update:{name:database+'/documents/'+w.path},updateTransforms:w.transforms.map(t=>t.kind==='serverTime'?{fieldPath:t.field,setToServerValue:'REQUEST_TIME'}:{fieldPath:t.field,increment:{integerValue:'1'}})}))},'synthetic-tag');}
    batch(){const batch=p.db.batch();return {create:(r,v)=>batch.create(r,v),commit:async()=>{await batch.commit();await this.publish();}};}
    async runTransaction(cb,settings){const result=await p.db.runTransaction(cb,settings);await this.publish();return result;}
  }
  const db=new WireDb(),witness=installPayrollCommitWitness(db,{allowed:path=>Boolean(ledger?.paths().includes(path)),fromProto:t=>new Stamp(t.seconds,t.nanos)});
  ledger=createPayrollRuntimeLedger({fixture:f,db,witness,isServerTimestamp:v=>v===sentinel,isIncrement:v=>v?.$inc===true,isTimestamp:v=>v instanceof Stamp,readTimestamp:v=>({seconds:v.seconds,nanoseconds:v.nanoseconds}),earliestMillis:900000});
  await ledger.seed();const source=loadPayrollFlowSource(buildPayrollFlowSource());
  const flow=source.createSensitivePayrollFlow({db:ledger.capture,authApi:{getUser:async uid=>structuredClone(f.users.get(uid))},now:()=>1000,readActivationMode:()=> 'enabled',serverTimestamp:()=>sentinel,increment:()=>({$inc:true}),timestampFromMillis:ms=>new Stamp(Math.floor(ms/1000),ms%1000*1000000)});
  const created=await flow.createPayrollCrewSessionV1(f.create);assert.equal(created.status,'crew-created');assert.equal(calls,2);assert.equal(ledger.writes(),12);const first=ledger.observerDiagnostic().association;assert.equal(first.requestWrites,4);
  assert.deepEqual(await flow.createPayrollCrewSessionV1(f.create),created);assert.equal(ledger.writes(),12);const replay=ledger.observerDiagnostic().association;assert.equal(replay.requestWrites,0);assert.ok(replay.scope>first.scope);assert.ok(replay.request>first.request);assert.equal(calls,3);
  await ledger.validate();await ledger.cleanup();assert.equal(p.deletes.length,12);assert.equal(calls,3); // seed, creation, read-started replay; no observer-generated RPC
});
test('runtime plan has eight synthetic seeds twenty-four fixed paths and a bounded four-audit expansion only',()=>{
  const f=fixture();assert.equal(f.seed.size,8);assert.equal(f.fixedPaths.length,24);assert.equal(new Set(f.fixedPaths).size,24);assert.ok([...f.seed.keys()].filter(p=>p.startsWith('sensitiveCrewWriteGrants/')).every(p=>f.seed.get(p).enabled===false));
  const p=ports();for(let i=0;i<4;i++)p.ledger.capture.doc('sensitiveVaultAuditEvents/'+String(i).repeat(8)+'-aaaa-aaaa-aaaa-aaaaaaaaaaaa');assert.equal(p.ledger.paths().length,28);
  assert.throws(()=>p.ledger.capture.doc('sensitiveVaultAuditEvents/ffffffff-ffff-ffff-ffff-ffffffffffff'));assert.throws(()=>p.ledger.capture.doc('unrelated/record'));
});
test('runtime scope fails before SDK work for wrong project credentials options proxy or wrong loopback port',()=>{
  const env={GCLOUD_PROJECT:P6_FLOW_PROJECT,GOOGLE_CLOUD_PROJECT:P6_FLOW_PROJECT,FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',PAL_APPROVED_P6_FLOW:'CONTROL_ROOM_ONE_RUN',METADATA_SERVER_DETECTION:'none',PAL_P6_FLOW_MODE:'COMBINED'};requirePayrollRuntimeScope(env);requirePayrollRuntimeScope({...env,PAL_P6_FLOW_MODE:'CREATION_DIAGNOSTIC'});
  for(const patch of [{GCLOUD_PROJECT:'pal-safety-hub'},{FIRESTORE_EMULATOR_HOST:'localhost:8095'},{GOOGLE_APPLICATION_CREDENTIALS:'private'},{NODE_OPTIONS:'--require=x'},{HTTPS_PROXY:'proxy'},{METADATA_SERVER_DETECTION:undefined},{METADATA_SERVER_DETECTION:'ping-only'},{PAL_P6_FLOW_MODE:undefined},{PAL_P6_FLOW_MODE:'unknown'}])assert.throws(()=>requirePayrollRuntimeScope({...env,...patch}));
  const entry=fs.readFileSync(new URL('./security-emulator/package6-payroll-flow.emulator.test.mjs',import.meta.url),'utf8');assert.ok(entry.indexOf('requirePayrollRuntimeScope(process.env)')<entry.indexOf("sdk('firebase-admin/app')"));
});

test('lifecycle preserves primary and cleanup failures while attempting both shutdown phases without private error text',async()=>{
  const calls=[];
  await assert.rejects(runPayrollRuntimeLifecycle({
    run:async()=>{calls.push('run');throw Object.assign(Error('PRIVATE primary'),{code:'permission-denied'});},
    cleanup:async()=>{calls.push('cleanup');throw Object.assign(Error('PRIVATE cleanup'),{code:'ERR_ASSERTION'});},
    terminate:async()=>{calls.push('terminate');throw Error('PRIVATE terminate');},
    deleteApp:async()=>{calls.push('delete');throw Error('PRIVATE delete');},
    diagnostic:()=>({slot:9,check:'TRANSFORM_RESULT',private:'PRIVATE payload'})
  }),error=>{
    assert.ok(error instanceof AggregateError);assert.equal(error.errors.length,5);
    assert.match(error.message,/PRIMARY_PERMISSION_DENIED.*CLEANUP_ASSERTION.*TERMINATE_FAILED.*DELETE_APP_FAILED.*BIND_TRANSFORM_RESULT_SLOT_9/);
    assert.doesNotMatch(JSON.stringify(error.errors.map(e=>({message:e.message,stack:e.stack})))+error.message,/PRIVATE/);return true;
  });assert.deepEqual(calls,['run','cleanup','terminate','delete']);
});

test('lifecycle retains cleanup-only failure and discards malformed diagnostic text; successful lifecycle returns normally',async()=>{
  const ok=async()=>{};
  for(const diagnostic of [()=>({slot:0,check:'PRIVATE raw'}),()=>({slot:28,check:'CONTENT'}),()=>{throw Error('PRIVATE');}]){
    await assert.rejects(runPayrollRuntimeLifecycle({run:ok,cleanup:async()=>{throw Error('PRIVATE');},terminate:ok,deleteApp:ok,diagnostic}),e=>{
      assert.equal(e.message,'P6_FLOW_RUNTIME_FAILED;P6_FLOW_CLEANUP_FAILED');assert.equal(e.errors.length,1);return true;
    });
  }
  await runPayrollRuntimeLifecycle({run:ok,cleanup:ok,terminate:ok,deleteApp:ok});
});

test('lifecycle captures bounded guard counts on failure independently of ledger validation and still shuts down hostile error objects',async()=>{
  const calls=[],ok=async()=>{calls.push('shutdown');};
  await assert.rejects(runPayrollRuntimeLifecycle({run:async()=>{throw {get code(){throw Error('PRIVATE getter');}};},cleanup:ok,terminate:ok,deleteApp:ok,blocked:()=>2}),e=>{
    assert.equal(e.message,'P6_FLOW_RUNTIME_FAILED;P6_FLOW_PRIMARY_FAILED;P6_FLOW_GUARD_BLOCKED_2');return true;
  });assert.equal(calls.length,3);
});

test('diagnostic reproduces committed-master unbound-ledger failure with changed server timestamp; ownership still refuses all deletion',async()=>{
  const p=ports();await p.ledger.seed();const transact=p.db.runTransaction;
  p.db.runTransaction=async cb=>{const result=await transact(cb);p.rows.get('dailyAccessSessions/'+p.f.token).createdAt=new Stamp(1000,0);return result;};
  const source=loadPayrollFlowSource(buildPayrollFlowSource()),f=p.f;
  const flow=source.createSensitivePayrollFlow({db:p.ledger.capture,authApi:{getUser:async uid=>structuredClone(f.users.get(uid))},now:()=>1000,readActivationMode:()=> 'enabled',serverTimestamp:()=>sentinel,increment:()=>({$inc:true}),timestampFromMillis:ms=>new Stamp(Math.floor(ms/1000),ms%1000*1000000)});
  await assert.rejects(runPayrollRuntimeLifecycle({run:()=>flow.createPayrollCrewSessionV1(f.create),cleanup:()=>p.ledger.cleanup(),terminate:async()=>{},deleteApp:async()=>{},diagnostic:p.ledger.diagnostic}),error=>{
    assert.match(error.message,/PRIMARY_PERMISSION_DENIED.*CLEANUP_ASSERTION.*BIND_TRANSFORM_RESULT_SLOT_9/);return true;
  });
  assert.equal(p.rows.has('sensitivePayrollForms/'+f.payrollId),true);assert.deepEqual(p.ledger.diagnostic(),{slot:9,check:'TRANSFORM_RESULT'});
  assert.equal(p.deletes.length,0);assert.equal(p.ledger.writes(),8);
});

test('diagnostic distinguishes exact batch version mismatch without binding or admitting foreign fields',async()=>{
  for(const variant of ['version','content']){
    const p=ports();await p.ledger.seed();const transact=p.db.runTransaction;
    p.db.runTransaction=async cb=>{const result=await transact(cb);if(variant==='version')p.versions.set(p.f.fixedPaths[9],new Stamp(1000,99));else p.rows.get(p.f.fixedPaths[9]).privateForeign='PRIVATE';return result;};
    await assert.rejects(p.ledger.capture.runTransaction(async tx=>{
      tx.create(p.ledger.capture.doc(p.f.fixedPaths[8]),{fixture:'master'});tx.create(p.ledger.capture.doc(p.f.fixedPaths[9]),{fixture:'session'});
    }));
    assert.deepEqual(p.ledger.diagnostic(),{slot:9,check:variant==='version'?'WRITE_VERSION':'CONTENT'});
    await assert.rejects(p.ledger.cleanup());assert.equal(p.deletes.length,0);assert.equal(p.ledger.writes(),8);
  }
});

test('retained cleanup symptom is not a unique cause: lost native acknowledgement can leave the same unbound master',async()=>{
  const p=ports();await p.ledger.seed();const transact=p.db.runTransaction;
  p.db.runTransaction=async cb=>{await transact(cb);throw Error('synthetic lost native commit acknowledgement');};
  const source=loadPayrollFlowSource(buildPayrollFlowSource()),f=p.f;
  const flow=source.createSensitivePayrollFlow({db:p.ledger.capture,authApi:{getUser:async uid=>structuredClone(f.users.get(uid))},now:()=>1000,readActivationMode:()=> 'enabled',serverTimestamp:()=>sentinel,increment:()=>({$inc:true}),timestampFromMillis:ms=>new Stamp(Math.floor(ms/1000),ms%1000*1000000)});
  await assert.rejects(runPayrollRuntimeLifecycle({run:()=>flow.createPayrollCrewSessionV1(f.create),cleanup:()=>p.ledger.cleanup(),terminate:async()=>{},deleteApp:async()=>{},diagnostic:p.ledger.diagnostic,nativeDiagnostic:p.ledger.nativeDiagnostic}),e=>{
    assert.match(e.message,/PRIMARY_PERMISSION_DENIED.*CLEANUP_ASSERTION.*LAST_NATIVE_RETURN_UNKNOWN/);return true;
  });
  assert.equal(p.rows.has('sensitivePayrollForms/'+f.payrollId),true);assert.equal(p.ledger.diagnostic(),null);
  assert.deepEqual(p.ledger.nativeDiagnostic(),{phase:'RETURN',code:'UNKNOWN',frame:null});assert.equal(p.deletes.length,0);
});

test('metadata detection is explicitly disabled at the scope guard and future runner without weakening the socket guard',()=>{
  const runner=fs.readFileSync(new URL('../tools/package6-payroll-flow-run.ps1',import.meta.url),'utf8');
  assert.ok(runner.includes("'METADATA_SERVER_DETECTION'='none'"));
  const entry=fs.readFileSync(new URL('./security-emulator/package6-payroll-flow.emulator.test.mjs',import.meta.url),'utf8');
  assert.ok(entry.indexOf('requirePayrollRuntimeScope(process.env)')<entry.indexOf("sdk('firebase-admin/app')"));
  assert.ok(entry.includes('assert.equal(guard.blocked(),0)')); // not warning suppression / ignored guard failures
});

test('ownership journal records exact fixed scope and original disabled grants before admitting four audit paths',()=>{
  const records=[],f=fixture(),admit=createPayrollOwnershipJournal(f,{create:line=>records.push(JSON.parse(line)),append:line=>records.push(JSON.parse(line))});
  assert.deepEqual(records[0].paths,f.fixedPaths);assert.equal(records[0].owner,f.owner);assert.equal(records[0].project,P6_FLOW_PROJECT);
  assert.deepEqual(records[0].grants.map(g=>g.restore.enabled),[false,false]);
  for(let i=0;i<4;i++)admit('sensitiveVaultAuditEvents/'+String(i).repeat(8)+'-aaaa-aaaa-aaaa-aaaaaaaaaaaa');
  assert.equal(records.length,5);assert.throws(()=>admit(records[1].path));assert.throws(()=>admit('unrelated/record'));
  assert.throws(()=>admit('sensitiveVaultAuditEvents/ffffffff-ffff-ffff-ffff-ffffffffffff'));assert.equal(records.length,5);
});

test('ownership journal persistence failures prevent construction and admission; a journal never authorizes deletion',async()=>{
  assert.throws(()=>createPayrollOwnershipJournal(fixture(),{create:()=>{throw Error('disk failed');},append:()=>{}}),/disk failed/);
  const p=ports(()=>{throw Error('disk failed');});
  assert.throws(()=>p.ledger.capture.doc('sensitiveVaultAuditEvents/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'),/disk failed/);
  assert.equal(p.ledger.paths().length,24);assert.equal(p.rows.size,0);
  await p.ledger.seed();p.rows.get(p.f.fixedPaths[0]).foreign=true;
  await assert.rejects(p.ledger.cleanup());assert.equal(p.deletes.length,0);
});

test('creation diagnostic is restricted to fifteen paths and twelve records with no submission checkout review or dynamic audit scope',async()=>{
  const p=ports(undefined,{creationOnly:true}),f=p.f,source=loadPayrollFlowSource(buildPayrollFlowSource());await p.ledger.seed();
  const flow=source.createSensitivePayrollFlow({db:p.ledger.capture,authApi:{getUser:async uid=>structuredClone(f.users.get(uid))},now:()=>1000,readActivationMode:()=> 'enabled',serverTimestamp:()=>sentinel,increment:()=>({$inc:true}),timestampFromMillis:ms=>new Stamp(Math.floor(ms/1000),ms%1000*1000000)});
  p.ledger.interrupt(3);await assert.rejects(flow.createPayrollCrewSessionV1(f.create),{code:'permission-denied'});assert.equal(p.rows.size,8);p.ledger.interrupt(0);
  const result=await flow.createPayrollCrewSessionV1(f.create);assert.equal(result.status,'crew-created');const writes=p.ledger.writes();assert.deepEqual(await flow.createPayrollCrewSessionV1(f.create),result);assert.equal(p.ledger.writes(),writes);
  assert.equal(p.rows.size,12);assert.equal(p.ledger.paths().length,15);assert.equal(p.ledger.scopeDenials(),0);
  for(const uid of ['crew-office','crew-admin'])assert.deepEqual(p.rows.get('sensitiveCrewWriteGrants/'+uid),f.seed.get('sensitiveCrewWriteGrants/'+uid));
  assert.equal(p.rows.has('sensitiveVaultAuditState/head'),false);await p.ledger.validate();await p.ledger.cleanup();assert.equal(p.deletes.length,12);assert.equal(p.rows.size,0);
  assert.throws(()=>p.ledger.capture.doc('sensitiveVaultAuditEvents/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'));
  const admit=createPayrollOwnershipJournal(f,{create:()=>{},append:()=>assert.fail('must not journal any audit expansion')});assert.throws(()=>admit('sensitiveVaultAuditEvents/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'));
  const entry=fs.readFileSync(new URL('./security-emulator/package6-payroll-flow.emulator.test.mjs',import.meta.url),'utf8');
  assert.ok(entry.indexOf("mark('DIAGNOSTIC_PASS');return;")<entry.indexOf('await flow().submitDailyAccess'));
});

test('native creation and zero-write replay require separate ordered markers and associated write counts',()=>{
  const entry=fs.readFileSync(new URL('./security-emulator/package6-payroll-flow.emulator.test.mjs',import.meta.url),'utf8');
  const create=entry.indexOf('assert.equal(ledger.writes()-beforeCreation,4)'),created=entry.indexOf("mark('CREATION_PASS')"),replayed=entry.indexOf("mark('CREATION_REPLAY_PASS')"),diagnostic=entry.indexOf("mark('DIAGNOSTIC_PASS')");
  assert.ok(create>=0&&create<created&&created<replayed&&replayed<diagnostic);
  for(const guard of ['assert.equal(creationAssociation.requestWrites,4)','assert.equal(ledger.writes(),count)','assert.equal(replayAssociation.requestWrites,0)','assert.ok(replayAssociation.scope>creationAssociation.scope)','assert.ok(replayAssociation.request>creationAssociation.request)','assert.equal(replayAssociation.transaction,true)'])assert.ok(entry.includes(guard));
  assert.deepEqual(P6_CREATION_MARKERS,['GUARD_PASS','SEEDED','DENIALS_PASS','CREATION_PASS','CREATION_REPLAY_PASS','DIAGNOSTIC_PASS','FIXTURE_CLEANUP_PASS','CLOSED_PASS'].map(s=>'P6_FLOW_'+s));
});

test('creation diagnostic classification cannot be credited as combined acceptance and requires exact diagnostic stages',()=>{
  const name='private payroll creation ownership diagnostic';
  const stdout=['TAP version 13',...P6_CREATION_MARKERS.map(m=>'# '+m),'# Subtest: '+name,'ok 1 - '+name,'1..1',...Object.entries({tests:1,suites:0,pass:1,fail:0,cancelled:0,skipped:0,todo:0}).map(([k,v])=>'# '+k+' '+v),'# duration_ms 1'].join('\n');
  assert.equal(classifyP6Flow(stdout,'',0,true).pass,true);assert.equal(classifyP6Flow(stdout,'',0).pass,false);
  for(const value of [stdout.replace('# P6_FLOW_DIAGNOSTIC_PASS\n',''),stdout.replace('# P6_FLOW_CREATION_REPLAY_PASS\n',''),stdout.replace('# P6_FLOW_CREATION_PASS\n',''),stdout.replace('# P6_FLOW_CREATION_PASS\n# P6_FLOW_CREATION_REPLAY_PASS','# P6_FLOW_CREATION_REPLAY_PASS\n# P6_FLOW_CREATION_PASS'),stdout+'\n# PRIVATE',stdout.replace('# P6_FLOW_CREATION_PASS','# P6_FLOW_SUBMIT_PASS')])assert.equal(classifyP6Flow(value,'',0,true).pass,false);
  assert.equal(classifyP6Flow(stdout,'warning',0,true).pass,false);assert.equal(classifyP6Flow(stdout,'',1,true).pass,false);
  const runner=fs.readFileSync(new URL('../tools/package6-payroll-flow-run.ps1',import.meta.url),'utf8');
  assert.ok(runner.includes("if($CreationDiagnostic){$workerArgs+='-CreationDiagnostic'}"));
  assert.ok(runner.includes("'PAL_P6_FLOW_MODE']=if($CreationDiagnostic){'CREATION_DIAGNOSTIC'}else{'COMBINED'}"));
  assert.ok(runner.includes('pal-p6-payroll-creation-diagnostic-runtime-r05'));assert.ok(runner.includes('pal-p6-payroll-creation-diagnostic-supervisor-r05'));
});
test('owned exact seed cleanup validates and deletes only eight present synthetic documents',async()=>{
  const p=ports();await p.ledger.seed();await p.ledger.validate();await p.ledger.cleanup();assert.equal(p.deletes.length,8);assert.equal(p.rows.size,0);
});
test('foreign contents or exact nanosecond version drift prevents ANY cleanup deletion',async()=>{
  for(const change of [p=>p.rows.get(p.f.fixedPaths[0]).foreign='tampered',p=>p.versions.set(p.f.fixedPaths[0],new Stamp(1000,2))]){
    const p=ports();await p.ledger.seed();change(p);await assert.rejects(p.ledger.cleanup());assert.equal(p.deletes.length,0);
  }
});
test('cleanup uses update-time preconditions and a racing writer is preserved instead of deleted',async()=>{
  const p=ports();await p.ledger.seed();const target=p.f.fixedPaths[0];p.onDelete(path=>{if(path===target)p.versions.set(path,new Stamp(1000,999));});
  await assert.rejects(p.ledger.cleanup(),{message:'FIXTURE_DELETE_FAILED'});assert.ok(p.rows.has(target));assert.ok(!p.deletes.includes(target));
});
test('result classifier requires all thirteen ordered stages exact TAP and zero stderr',()=>{
  const name='private payroll crew creation checkout and entitled review form one atomic flow';
  const lines=['TAP version 13',...P6_FLOW_MARKERS.map(m=>'# '+m),'# Subtest: '+name,'ok 1 - '+name,'1..1',...Object.entries({tests:1,suites:0,pass:1,fail:0,cancelled:0,skipped:0,todo:0}).map(([k,v])=>'# '+k+' '+v),'# duration_ms 1'];const stdout=lines.join('\n');
  assert.equal(classifyP6Flow(stdout,'',0).pass,true);
  for(const value of [stdout.replace('# P6_FLOW_CREATION_PASS\n',''),stdout+'\n# PRIVATE',stdout.replace('# pass 1','# pass 0')])assert.equal(classifyP6Flow(value,'',0).pass,false);
  assert.equal(classifyP6Flow(stdout,'private provider error',0).pass,false);assert.equal(classifyP6Flow(stdout,'',1).pass,false);
});

test('actual closed crew writer executes through the proposed ledger with synthetic native ports without masking denials',async()=>{
  const p=ports(),source=loadPayrollFlowSource(buildPayrollFlowSource()),f=p.f;await p.ledger.seed();
  const flow=source.createSensitivePayrollFlow({db:p.ledger.capture,authApi:{getUser:async uid=>structuredClone(f.users.get(uid))},now:()=>1000,readActivationMode:()=> 'enabled',serverTimestamp:()=>sentinel,increment:()=>({$inc:true}),timestampFromMillis:ms=>new Stamp(Math.floor(ms/1000),ms%1000*1000000)});
  for(const uid of ['crew-office','crew-admin','crew-employee'])await assert.rejects(flow.createPayrollCrewSessionV1({auth:f.auths.get(uid),data:f.create.data}),{code:'permission-denied'});
  await flow.createPayrollCrewSessionV1(f.create);await flow.submitDailyAccess({data:f.payload});
  await flow.recordPayrollCheckoutV1({auth:f.auths.get('crew-foreman'),data:f.checkout});
  for(const [uid,body]of [['crew-office',f.office],['crew-admin',f.admin]]){const path='sensitiveCrewWriteGrants/'+uid,grant=f.seed.get(path);await p.ledger.changeSeed(path,{...grant,enabled:true});await flow.recordPayrollCheckoutV1({auth:f.auths.get(uid),data:body});await p.ledger.changeSeed(path,grant);}
  assert.equal((await flow.getSensitivePayrollReviewV1({auth:f.reviewAuth,data:f.reviewData})).record.documentData.rows[0].totalHours,'10.00');
  for(const uid of ['crew-office','crew-foreman'])await assert.rejects(flow.getSensitivePayrollReviewV1({auth:f.auths.get(uid),data:f.reviewData}),{code:'permission-denied'});
  await flow.getSensitivePayrollReviewV1({auth:f.auths.get('crew-admin'),data:f.reviewData});
  assert.equal(p.ledger.paths().length,28);await p.ledger.validate();assert.equal(p.ledger.scopeDenials(),0);await p.ledger.cleanup();assert.equal(p.rows.size,0);assert.equal(p.deletes.length,25);
});

test('combined r02 proposal preserves creation evidence and bounds source grants records audit paths and independent closure',()=>{
  const runner=fs.readFileSync(new URL('../tools/package6-payroll-flow-run.ps1',import.meta.url),'utf8'),entry=fs.readFileSync(new URL('./security-emulator/package6-payroll-flow.emulator.test.mjs',import.meta.url),'utf8'),classifier=fs.readFileSync(new URL('../tools/package6-payroll-flow-evidence.mjs',import.meta.url),'utf8');
  for(const text of [runner,entry,classifier]){assert.ok(text.includes('pal-p6-payroll-flow-runtime-r02'));assert.ok(text.includes('pal-p6-payroll-creation-diagnostic-runtime-r05'));assert.ok(!text.includes('pal-p6-payroll-flow-runtime-r01'));}
  assert.ok(runner.includes('pal-p6-payroll-flow-supervisor-r02'));assert.ok(runner.includes('180000 2097152'));assert.ok(runner.includes('90000 2097152'));assert.ok(runner.includes('Stop-OwnedLocalService $service'));
  const f=fixture();assert.equal(f.seed.size,8);assert.equal(f.fixedPaths.length,24);assert.equal(f.maxAuditPaths,4);assert.ok([...f.seed].filter(([p])=>p.startsWith('sensitiveCrewWriteGrants/')).every(([,r])=>r.enabled===false));
  for(const guard of ['await ledger.changeSeed(p,original)','await reject(flow().recordPayrollCheckoutV1(request(uid,body)))','await ledger.validate()','await ledger.cleanup()','nativeDiagnostic:()=>ledger?.nativeDiagnostic()','observerDiagnostic:()=>ledger?.observerDiagnostic()'])assert.ok(entry.includes(guard),guard);
  assert.deepEqual(P6_FLOW_MARKERS,['GUARD_PASS','SEEDED','DENIALS_PASS','CREATION_PASS','SUBMIT_PASS','REPLAY_PASS','CHECKOUT_PASS','CORRECTIONS_PASS','REVIEW_PASS','REVOCATION_PASS','MATRIX_PASS','FIXTURE_CLEANUP_PASS','CLOSED_PASS'].map(s=>'P6_FLOW_'+s));
});

test('reviewed source manifest and every runner file pin match current bytes without SDK or process execution',()=>{
  assert.deepEqual(JSON.parse(fs.readFileSync(new URL('../PAL_CONTROL/PACKAGE_6_PAYROLL_FLOW_SOURCE_MANIFEST.json',import.meta.url))),buildPayrollFlowSource().manifest);
  const runner=fs.readFileSync(new URL('../tools/package6-payroll-flow-run.ps1',import.meta.url),'utf8');
  const pins=[...runner.matchAll(/Require-OwnedFile \(Join-Path \$repo '([^']+)'\) (\d+) '([a-f0-9]{64})'/g)];assert.equal(pins.length,52);
  for(const pin of pins){const bytes=fs.readFileSync(new URL('../'+pin[1].replaceAll('\\','/'),import.meta.url));assert.equal(bytes.length,Number(pin[2]),pin[1]);assert.equal(createHash('sha256').update(bytes).digest('hex'),pin[3],pin[1]);}
  assert.ok(runner.indexOf('if($PreparationSelfTest)')<runner.indexOf("$stage='JAVA_START'"));assert.ok(runner.includes("[IO.FileMode]::CreateNew"));assert.ok(runner.includes("pal-rules-affected-keys-r01.lock"));
  assert.ok(runner.includes("P6_FLOW_CLOSED_PASS"));assert.ok(runner.includes("180000 2097152"));assert.ok(runner.includes("90000 2097152"));
});
