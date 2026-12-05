// Preparation/ownership contracts only. No SDK import or execution permission.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {payrollCrewFixture} from '../helpers/package6-payroll-flow-fixture.mjs';
import {cleanupOwnedManifest} from '../rules-affected-keys-fixture-ownership.mjs';
import {withPayrollWitness,safePayrollErrorCode,safePayrollErrorFrame,PAYROLL_OBSERVER_PHASES} from './package6-payroll-commit-witness.mjs';
export const P6_FLOW_PROJECT='demo-pal-package6-payroll-flow';
export function requirePayrollRuntimeScope(env){
  assert.equal(env.GCLOUD_PROJECT,P6_FLOW_PROJECT);assert.equal(env.GOOGLE_CLOUD_PROJECT,P6_FLOW_PROJECT);assert.equal(env.FIRESTORE_EMULATOR_HOST,'127.0.0.1:8095');assert.equal(env.PAL_APPROVED_P6_FLOW,'CONTROL_ROOM_ONE_RUN');
  assert.equal(env.METADATA_SERVER_DETECTION,'none');
  assert.ok(['COMBINED','CREATION_DIAGNOSTIC'].includes(env.PAL_P6_FLOW_MODE));
  for(const key of ['GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN','FIREBASE_AUTH_EMULATOR_HOST','STORAGE_EMULATOR_HOST','NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY'])assert.ok(!env[key]);
}
const sha=v=>createHash('sha256').update(v).digest('hex');
// Keep every failing lifecycle phase visible without printing provider errors or
// assertion operands (which may contain private records). Ports are injected;
// this helper never opens a connection, starts a process or authorizes cleanup.
export async function runPayrollRuntimeLifecycle({run,cleanup,terminate,deleteApp,diagnostic=()=>null,nativeDiagnostic=()=>null,observerDiagnostic=()=>null,witnessDiagnostic=()=>[],blocked=()=>null}){
  const errors=[];
  for(const [phase,action]of [['PRIMARY',run],['CLEANUP',cleanup],['TERMINATE',terminate],['DELETE_APP',deleteApp]]){
    try{await action();}catch(error){
      let code='FAILED';try{code=error?.code==='permission-denied'?'PERMISSION_DENIED':error?.code==='ERR_ASSERTION'?'ASSERTION':'FAILED';}catch{}
      errors.push(Error('P6_FLOW_'+phase+'_'+code));
    }
  }
  if(errors.length){
    let detail=null;try{detail=diagnostic();}catch{}
    if(detail&&Number.isInteger(detail.slot)&&detail.slot>=0&&detail.slot<28&&['CONTENT','READBACK','COMMIT_RECEIPT','SERVER_TIME_TYPE','SERVER_TIME_WINDOW','TRANSFORM_RESULT','LITERAL_TIME','UPDATE_TIME_TYPE','WRITE_VERSION'].includes(detail.check)){
      errors.push(Error('P6_FLOW_BIND_'+detail.check+'_SLOT_'+detail.slot));
    }
    const validCode=code=>typeof code==='string'&&/^(NONE|UNKNOWN|POLICY_DENIED|INTERRUPTED|ASSERTION|TYPE_ERROR|RANGE_ERROR|GRPC_(?:[0-9]|1[0-6]))$/.test(code);
    const frame=row=>row&&['P6_OBSERVER','P6_LEDGER','SDK_FIRESTORE','SDK_WRITE_BATCH','SDK_TRANSACTION'].includes(row.tag)&&Number.isInteger(row.line)&&row.line>0&&row.line<=50000&&Number.isInteger(row.column)&&row.column>0&&row.column<=5000?'_FRAME_'+row.tag+'_L_'+row.line+'_C_'+row.column:'';
    try{const last=nativeDiagnostic();if(last&&['CALLBACK','RETURN'].includes(last.phase)&&validCode(last.code))errors.push(Error('P6_FLOW_LAST_NATIVE_'+last.phase+'_'+last.code+frame(last.frame)));}catch{}
    try{const row=observerDiagnostic();if(row&&PAYROLL_OBSERVER_PHASES.includes(row.phase)&&validCode(row.code)&&typeof row.sent==='boolean'&&typeof row.resolved==='boolean'&&[row.write,row.transform].every(v=>Number.isInteger(v)&&v>=-1&&v<=63)){
      const a=row.association,association=a&&[a.scope,a.request].every(v=>Number.isInteger(v)&&v>0&&v<=1000000)&&Number.isInteger(a.requestWrites)&&a.requestWrites>=0&&a.requestWrites<=8&&typeof a.transaction==='boolean'?'_SCOPE_'+a.scope+'_REQ_'+a.request+'_WRITES_'+a.requestWrites+'_TX_'+Number(a.transaction):'';
      errors.push(Error('P6_FLOW_OBSERVER_'+row.phase+'_'+row.code+'_SENT_'+Number(row.sent)+'_RESOLVED_'+Number(row.resolved)+'_W_'+row.write+'_T_'+row.transform+association+frame(row.frame)));
    }}catch{}
    try{const rows=witnessDiagnostic();if(Array.isArray(rows)&&rows.length<=2)for(const row of rows)if(['BEGIN','ACTION','TAKE','CANCEL'].includes(row.phase)&&validCode(row.code))errors.push(Error('P6_FLOW_WITNESS_'+row.phase+'_'+row.code+frame(row.frame)));}catch{}
    try{const count=blocked();if(Number.isSafeInteger(count)&&count>=0&&count<=1000000)errors.push(Error('P6_FLOW_GUARD_BLOCKED_'+count));}catch{}
    throw new AggregateError(errors,'P6_FLOW_RUNTIME_FAILED;'+errors.map(e=>e.message).join(';'));
  }
}
export function payrollRuntimeFixture(owner,{creationOnly=false}={}){
  assert.equal(typeof creationOnly,'boolean');
  assert.match(owner,/^p6flow-[a-f0-9]{32}$/);const f=payrollCrewFixture();
  f.createBody.workDate=new Date().toISOString().slice(0,10);f.createBody.creationSecret=sha(owner+'-creation');f.createBody.correlationId=owner+'-create';
  for(const [p,r]of f.docs)r.fixtureOwner=owner;
  for(const uid of ['crew-office','crew-admin']){f.grant(uid);const grant=f.docs.get('sensitiveCrewWriteGrants/'+uid);grant.enabled=false;grant.approvalId=owner+'-'+uid;}
  const token=sha('pal-crew-link-v1\0crew-foreman\0'+f.createBody.creationSecret).slice(0,48),payrollId=sha('pal-private-payroll-v1\0project-1\0'+f.createBody.workDate);
  const payload={...f.payload,token,requestSecret:sha(owner+'-submission')};
  const confirmation=sha('pal-daily-access-receipt-v2\0'+token+'\0'+payload.requestSecret);
  const checkout={token,submissionId:confirmation,timeIn:'07:30',timeOut:'15:30',expectedVersion:0,idempotencyKey:'checkout-1',correlationId:owner+'-checkout'};
  const office={...checkout,timeOut:'16:30',expectedVersion:1,idempotencyKey:'office-correction',correlationId:owner+'-office'};
  const admin={...checkout,timeOut:'17:30',expectedVersion:2,idempotencyKey:'admin-correction',correlationId:owner+'-admin'};
  const operations=[['create','crew-foreman',f.createBody],['checkout','crew-foreman',checkout],['checkout','crew-office',office],['checkout','crew-admin',admin]].map(([kind,uid,body])=>sha(JSON.stringify(['crew-write-v1',kind,uid,body.idempotencyKey])));
  let fixedPaths=[...f.docs.keys(),'sensitivePayrollForms/'+payrollId,'dailyAccessSessions/'+token,'sensitiveDailyAccessVaults/'+sha(token+'\0'+confirmation),'dailyAccessSessions/'+token+'/submissions/'+confirmation,
    ...operations.flatMap(id=>['sensitiveDailyAccessVaults/crewop_'+id,'sensitiveDailyAccessVaults/crewaudit_'+id]),'sensitiveVaultAuditState/head',
    ...['crew-office','crew-admin','crew-employee'].map(uid=>'dailyAccessSessions/'+sha('pal-crew-link-v1\0'+uid+'\0'+f.createBody.creationSecret).slice(0,48))];
  assert.equal(f.docs.size,8);assert.equal(fixedPaths.length,24);assert.equal(new Set(fixedPaths).size,24);
  if(creationOnly){fixedPaths=fixedPaths.filter((_,i)=>i<10||i===12||i===13||i>=21);assert.equal(fixedPaths.length,15);}
  return {owner,seed:new Map([...f.docs].map(([p,r])=>[p,structuredClone(r)])),fixedPaths,maxAuditPaths:creationOnly?0:4,payrollId,token,confirmation,payload,checkout,office,admin,
    create:f.createRequest(),auths:f.auths,users:f.users,reviewAuth:f.auth,reviewData:{payrollId,purpose:'Synthetic payroll processing',correlationId:owner+'-review'}};
}

// Persist scope BEFORE any seed or dynamically allocated audit path can be
// used. A journal records planned ownership, NOT validated contents or cleanup
// authority; the exact-content/version ledger remains mandatory.
export function createPayrollOwnershipJournal(f,{create,append}){
  assert.equal(f.fixedPaths.length,f.maxAuditPaths===0?15:24);assert.equal(new Set(f.fixedPaths).size,f.fixedPaths.length);
  assert.match(f.owner,/^p6flow-[a-f0-9]{32}$/);
  const grants=['crew-office','crew-admin'].map(uid=>{
    const path='sensitiveCrewWriteGrants/'+uid,row=f.seed.get(path);assert.equal(row.uid,uid);assert.equal(row.enabled,false);
    return {path,restore:structuredClone(row)};
  });
  create(JSON.stringify({version:1,project:P6_FLOW_PROJECT,owner:f.owner,paths:[...f.fixedPaths],grants})+'\n');
  const allocated=new Set();
  return path=>{
    assert.match(path,/^sensitiveVaultAuditEvents\/[a-f0-9-]{36}$/);assert.ok(!allocated.has(path));assert.ok(allocated.size<f.maxAuditPaths);
    append(JSON.stringify({version:1,path})+'\n');allocated.add(path);
  };
}

// The runtime supplies real read/transaction/FieldValue ports. This ledger is
// NOT a database model. It validates committed contents before binding exact
// timestamp snapshots; cleanup never trusts an unvalidated readback as ownership.
export function createPayrollRuntimeLedger({fixture:f,db,witness,isServerTimestamp,isIncrement,isTimestamp,readTimestamp,earliestMillis,onAdmitPath=()=>{}}){
  assert.ok(witness&&['begin','take','cancel'].every(k=>typeof witness[k]==='function'));
  let witnessFailures=[],witnessUnsafe=false;
  const scoped=async action=>{
    assert.equal(witnessUnsafe,false);witnessFailures=[];
    return withPayrollWitness(witness,action,row=>{witnessFailures.push(row);if(['BEGIN','CANCEL'].includes(row.phase))witnessUnsafe=true;});
  };
  const allowed=new Set(f.fixedPaths),baseline=new Map(f.fixedPaths.map(p=>[p,null])),versions=new Map();let interrupt=0,writes=0,scopeDenials=0;
  const auditPaths=new Set();let firstBindFailure=null,lastNativeFailure=null,check='CONTENT',slot=-1;
  function allow(path){
    if(!allowed.has(path)){
      try{assert.match(path,/^sensitiveVaultAuditEvents\/[a-f0-9-]{36}$/);assert.ok(auditPaths.size<f.maxAuditPaths);}catch(error){scopeDenials++;throw error;}
      onAdmitPath(path);auditPaths.add(path);allowed.add(path);baseline.set(path,null);
    }return path;
  }
  const ref=path=>{allow(path);const native=db.doc(path);return {path,id:native.id,get:()=>native.get(),collection:name=>({doc:id=>ref(path+'/'+name+'/'+id)})};};
  function actualRef(r){assert.ok(allowed.has(r.path));return db.doc(r.path);}
  function canonical(value){
    if(isTimestamp(value))return {$p6Time:readTimestamp(value)};
    if(Array.isArray(value))return value.map(canonical);
    if(value&&typeof value==='object')return Object.fromEntries(Object.entries(value).map(([k,v])=>[k,canonical(v)]));
    return value;
  }
  function stamp(value){assert.ok(isTimestamp(value));const t=readTimestamp(value);assert.ok(Number.isSafeInteger(t.seconds)&&Number.isInteger(t.nanoseconds)&&t.nanoseconds>=0&&t.nanoseconds<1000000000);return t;}
  const compare=(a,b)=>a.seconds===b.seconds?a.nanoseconds-b.nanoseconds:a.seconds-b.seconds;
  function resolve(value,actual,prior,transforms,field){
    check='CONTENT';
    if(isServerTimestamp(value)){
      check='SERVER_TIME_TYPE';const t=stamp(actual),millis=t.seconds*1000+Math.floor(t.nanoseconds/1000000);check='SERVER_TIME_WINDOW';assert.ok(millis>=earliestMillis&&millis<=Date.now()+2000);
      check='TRANSFORM_RESULT';const result=transforms.get(field);assert.equal(result?.kind,'serverTime');assert.deepEqual(t,stamp(result.value));transforms.delete(field);return canonical(actual);
    }
    if(isIncrement(value)){check='TRANSFORM_RESULT';const result=transforms.get(field);assert.equal(result?.kind,'increment');assert.equal(actual,result.value);assert.equal(actual,(prior||0)+1);transforms.delete(field);return actual;}
    if(isTimestamp(value)){check='LITERAL_TIME';assert.deepEqual(canonical(actual),canonical(value));return canonical(value);}
    if(Array.isArray(value)){assert.ok(Array.isArray(actual));assert.equal(actual.length,value.length);return value.map((v,i)=>resolve(v,actual[i],prior?.[i],transforms,field+'.'+i));}
    if(value&&typeof value==='object'){assert.ok(actual&&typeof actual==='object');assert.deepEqual(Object.keys(actual).sort(),Object.keys(value).sort());return Object.fromEntries(Object.entries(value).map(([k,v])=>[k,resolve(v,actual[k],prior?.[k],transforms,field?field+'.'+k:k)]));}
    assert.equal(actual,value);return actual;
  }
  async function bind(staged,receipt){
    const pending=new Map();
    try{
    slot=0;check='COMMIT_RECEIPT';assert.equal(receipt?.writes.length??0,staged.length);
    if(receipt)stamp(receipt.commitTime);let requestTime=null;
    for(const [i,{kind,path,value}]of staged.entries()){slot=[...allowed].indexOf(path);check='COMMIT_RECEIPT';const write=receipt.writes[i];assert.equal(write.path,path);
      const transforms=new Map();for(const result of write.transforms){assert.ok(!transforms.has(result.field));transforms.set(result.field,result);if(result.kind==='serverTime'){const time=stamp(result.value);if(requestTime)assert.deepEqual(time,requestTime);requestTime=time;}}
      check='READBACK';assert.ok(!pending.has(path));const snap=await db.doc(path).get();assert.ok(snap.exists);check='CONTENT';
      const previous=baseline.get(path),expected=kind==='update'?{...previous,...value}:value;
      const data=canonical(snap.data());
      // Compare old canonical fields exactly; resolve ONLY new sentinel fields.
      const out={};for(const [k,v]of Object.entries(expected)){
        if(kind==='update'&&!Object.hasOwn(value,k)){check='CONTENT';assert.deepEqual(data[k],v);out[k]=data[k];}
        else out[k]=resolve(v,snap.data()[k],previous?.[k],transforms,k);
      }
      check='CONTENT';assert.deepEqual(Object.keys(data).sort(),Object.keys(expected).sort());check='TRANSFORM_RESULT';assert.equal(transforms.size,0);
      check='UPDATE_TIME_TYPE';const version=stamp(snap.updateTime);check='WRITE_VERSION';assert.deepEqual(version,stamp(write.updateTime));assert.ok(compare(version,stamp(receipt.commitTime))<=0);
      if(versions.has(path)){const order=compare(version,stamp(versions.get(path)));assert.ok(order>=0);if(!isDeepStrictEqual(data,previous))assert.ok(order>0);}
      pending.set(path,{data:out,time:snap.updateTime});
    }
    }catch(error){firstBindFailure??=Object.freeze({slot,check});throw error;}
    for(const [p,r]of pending){baseline.set(p,r.data);versions.set(p,r.time);}writes+=staged.length;
  }
  const capture={doc:ref,collection:name=>({doc:id=>ref(name+'/'+id)}),runTransaction:async(callback,settings)=>{
    let staged=[],settled,completed=false;lastNativeFailure=null;
    try{settled=await scoped(()=>db.runTransaction(async tx=>{
      completed=false;const attempt=[];let writing=false;
      const stage=(kind,r,value)=>{assert.ok(allowed.has(r.path));writing=true;if(interrupt&&attempt.length+1===interrupt)throw Error('P6_SYNTHETIC_INTERRUPTION');attempt.push({kind,path:r.path,value});tx[kind](actualRef(r),value);};
      const reply=await callback({get:r=>{assert.equal(writing,false);return tx.get(actualRef(r));},create:(r,v)=>stage('create',r,v),set:(r,v)=>stage('set',r,v),update:(r,v)=>stage('update',r,v)});staged=attempt;completed=true;return reply;
    },settings));}catch(error){
      lastNativeFailure=Object.freeze({phase:completed?'RETURN':'CALLBACK',code:safePayrollErrorCode(error),frame:safePayrollErrorFrame(error)});throw error;
    }await bind(staged,settled.receipt);return settled.result;
  }};
  return {capture,paths:()=>[...allowed],writes:()=>writes,scopeDenials:()=>scopeDenials,interrupt:n=>interrupt=n,diagnostic:()=>firstBindFailure,nativeDiagnostic:()=>lastNativeFailure,observerDiagnostic:()=>witness.diagnostic?.()??null,witnessDiagnostic:()=>[...witnessFailures],
    async seed(){const snapshots=await db.getAll(...f.fixedPaths.map(p=>db.doc(p)));assert.ok(snapshots.every(s=>!s.exists));const batch=db.batch();for(const [p,r]of f.seed)batch.create(db.doc(p),r);const settled=await scoped(()=>batch.commit());await bind([...f.seed].map(([path,value])=>({kind:'create',path,value})),settled.receipt);},
    async changeSeed(path,row){assert.ok(f.seed.has(path));const settled=await scoped(()=>db.doc(path).set(row));await bind([{kind:'set',path,value:row}],settled.receipt);},
    async validate(){assert.equal(witnessUnsafe,false);for(const path of allowed){const s=await db.doc(path).get();assert.deepEqual(s.exists?canonical(s.data()):null,baseline.get(path));if(s.exists)assert.deepEqual(canonical(s.updateTime),canonical(versions.get(path)));}},
    async cleanup(){
      assert.equal(witnessUnsafe,false); // An unclosed commit scope cannot authorize deletion.
      // Validate ALL contents, then re-read ALL before the helper's first delete.
      for(let i=0;i<2;i++)for(const path of allowed){const s=await db.doc(path).get();assert.deepEqual(s.exists?canonical(s.data()):null,baseline.get(path));if(s.exists)assert.deepEqual(canonical(s.updateTime),canonical(versions.get(path)));}
      await cleanupOwnedManifest({manifest:[...allowed],owner:f.owner,read:async p=>{assert.ok(allowed.has(p));const s=await db.doc(p).get();if(!s.exists)return null;assert.deepEqual(canonical(s.data()),baseline.get(p));assert.deepEqual(canonical(s.updateTime),canonical(versions.get(p)));return {fixtureOwner:f.owner};},remove:p=>{assert.ok(allowed.has(p));return db.doc(p).delete({lastUpdateTime:versions.get(p)});}});
    }
  };
}
