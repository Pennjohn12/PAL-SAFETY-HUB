// Extends the existing transaction fixture; no second datastore/SDK harness.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
import {fixture} from './linked-field-submission-fixture.mjs';
const require=createRequire(import.meta.url);
const {snapshotLinkedFieldAuth,snapshotLinkedFieldEmployee}=require('../../functions/linked-field-snapshot-providers');
const {createLinkedFieldPendingCallableCandidate}=require('../../functions/linked-field-pending-callable-candidate');
const catalog=require('../../functions/linked-field-form-catalog.json');
const copy=structuredClone;
export class ModelTimestamp{constructor(s,n){this._seconds=s;this._nanoseconds=n;}get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
export class ModelFieldValue{static serverTimestamp(){return new ModelFieldValue();}}
export function pendingFixture(){
  const f=fixture();f.auth.tokensValidAfterTime=new Date(900000).toISOString();
  const auths=new Map([[f.auth.uid,f.auth]]),calls=[],authReads=[];let mode='enabled',clock=1000;
  function pendingQuery(filters=[],after=null,cap=null){return {pendingQuery:true,filters,after,cap,
    where:(field,op,value)=>{assert.equal(op,'==');return pendingQuery([...filters,[field,value]],after,cap);},
    orderBy:(field,direction)=>{assert.equal(field,'__name__');assert.equal(direction,'asc');return pendingQuery(filters,after,cap);},
    startAfter:id=>pendingQuery(filters,id,cap),limit:n=>pendingQuery(filters,after,n)};}
  const snap=row=>({exists:row.exists,data:()=>{const v=row.data();if(v.createdAt)v.createdAt=new ModelTimestamp(v.createdAt.seconds,v.createdAt.nanoseconds);return v;}});
  const db={doc:f.options.db.doc,collection:name=>name==='employeeFieldPendingRequests'?pendingQuery():f.options.db.collection(name),
    runTransaction:(callback,options)=>f.options.db.runTransaction(async tx=>{
      let written=false;
      return callback({create:(ref,value)=>{written=true;tx.create(ref,value);},get:async ref=>{
        assert.equal(written,false);
        if(!ref.pendingQuery){const r=await tx.get(ref);return ref.path?snap(r):r;}
        assert.equal(ref.cap,20);assert.deepEqual(ref.filters.map(([k])=>k),['actorUid','projectId','formType']);
        const docs=[...f.docs].filter(([p,r])=>p.startsWith('employeeFieldPendingRequests/')&&ref.filters.every(([k,v])=>r[k]===v))
          .sort(([a],[b])=>a<b?-1:a>b?1:0).filter(([p])=>ref.after===null||p.split('/')[1]>ref.after).slice(0,ref.cap)
          .map(([p,row])=>({id:p.split('/')[1],...snap({exists:true,data:()=>copy(row)})}));
        return {size:docs.length,docs};
      }});
    },options)};
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const options={db,authApi:{getUser:async uid=>{authReads.push(uid);assert.ok(auths.has(uid));return copy(auths.get(uid));}},
    Timestamp:ModelTimestamp,FieldValue:ModelFieldValue,now:()=>clock,readActivationMode:()=>mode,
    HttpsError,onCall:(caps,fn)=>{assert.equal(caps.region,'us-central1');assert.equal(caps.maxInstances,1);assert.equal(caps.timeoutSeconds,30);assert.equal(caps.concurrency,1);return fn;},
    serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'};
  const routes=createLinkedFieldPendingCallableCandidate(options);
  const auth=uid=>({uid,token:{email:auths.get(uid).email,email_verified:true,auth_time:990,iat:995,exp:1200}});
  function body(type='harness-checklist',key='pending-operation-123'){
    const payload={date:'2026-10-28',[type==='scissor-lift-inspection'?'operator_name':'inspector_name']:'Synthetic inspector'};
    for(const [k,r] of Object.entries(catalog.forms[type]))if(r.kind==='radio')payload[k]=r.values[0];
    if(type==='scaffold-checklist')Object.assign(payload,{inspector_signature:'Synthetic signer',attestation_confirmed:'yes'});
    if(type==='scissor-lift-inspection')Object.assign(payload,{operator_signature:'Synthetic signer',attestation_confirmed:'yes'});
    return {...f.body,formType:type,boundedFormPayload:payload,idempotencyKey:key};
  }
  const id=(uid,key)=>'p_'+createHash('sha256').update(JSON.stringify(['linked-field-pending-v1','operation',uid,key])).digest('hex');
  const invoke=async(name,data,uid='auth-1')=>{calls.push(name);return routes[name]({auth:auth(uid),data});};
  function addPeer(){
    const uid='auth-2',employeeId='employee-2',email='peer@example.invalid',user={uid,email,emailVerified:true,disabled:false,tokensValidAfterTime:new Date(900000).toISOString()};
    const employee={id:employeeId,emailCanonical:email,identityVersion:1};auths.set(uid,user);
    const link={...f.docs.get('employeeIdentityLinks/auth-1'),authUid:uid,authEmailCanonical:email,employeeId,
      authSnapshotHash:snapshotLinkedFieldAuth(user),employeeSnapshotHash:snapshotLinkedFieldEmployee(employee)};
    f.docs.set('users/'+uid,{uid,email,accountState:'active',disabled:false});f.docs.set('employees/'+employeeId,employee);
    f.docs.set('employeeIdentityLinks/'+uid,link);f.docs.set('employeeIdentityClaims/'+employeeId,
      Object.fromEntries(['employeeId','authUid','creatorUid','approvingUid','state','version','lockVersion'].map(k=>[k,link[k]])));
    f.docs.get('projects/project-1').memberUids.push(uid);return uid;
  }
  return {f,options,routes,auth,auths,body,id,invoke,calls,authReads,addPeer,
    mode:v=>{mode=v;},clock:v=>{clock=v;},rows:()=>copy([...f.docs].filter(([p])=>p.startsWith('employeeFieldPending')))};
}
