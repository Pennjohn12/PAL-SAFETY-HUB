// Synthetic transaction store only; no SDK, Auth provider, rules or browser.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {buildPayrollFlowCandidate} from '../../tools/package6-payroll-flow-candidate.mjs';
import {buildPayrollFlowSource,loadPayrollFlowSource} from '../../tools/package6-payroll-flow-source.mjs';
import {payrollReviewFixture} from './sensitive-payroll-review-fixture.mjs';
const require=createRequire(import.meta.url);
export const flowCandidate=buildPayrollFlowCandidate();
const source=loadPayrollFlowSource(buildPayrollFlowSource());
const {dailyAccessReceiptId}=require('../../functions/public-capability-policy');
const clone=value=>{
  if(value===null||typeof value!=='object')return value;
  if(value instanceof Date)return new Date(value);
  if(Array.isArray(value))return value.map(clone);
  return Object.fromEntries(Object.entries(value).map(([k,v])=>[k,clone(v)]));
};
export function payrollFlowFixture(){
  const base=payrollReviewFixture(),docs=base.docs,payroll=clone(base.payroll);payroll.documentData.rows=[];
  docs.set('sensitivePayrollForms/payroll-1',payroll);
  const payload={token:'a'.repeat(48),requestSecret:'b'.repeat(64),employeeName:'Synthetic Worker',timeIn:'07:30',unionLocal:'Test Local',last4Ssn:'0000',signature:'Synthetic Worker',confirmedFormKeys:['payroll']};
  const confirmation=dailyAccessReceiptId(payload.token,payload.requestSecret),sessionPath='dailyAccessSessions/'+payload.token;
  docs.set(sessionPath,{status:'Active',expiresAt:{toDate:()=>new Date(Date.now()+60000)},projectId:'project-1',projectName:'Synthetic',workDate:'2026-10-31',submissionCount:0,forms:[{key:'payroll',formId:'payroll-1'}]});
  let commits=0,writes=0,failAt=0,loseAck=false,retry=false,hook=null;
  const ref=path=>({path,id:path.split('/').at(-1),collection:name=>({doc:id=>ref(path+'/'+name+'/'+id)}),get:async()=>snapshot(path)});
  const snapshot=path=>({exists:docs.has(path),data:()=>clone(docs.get(path))});
  const db={doc:ref,collection:name=>({doc:id=>ref(name+'/'+id)}),runTransaction:async(callback,options)=>{
    if(options)assert.deepEqual(options,{maxAttempts:3});
    async function attempt(){let writing=false;const staged=[];
      const stage=(kind,r,data)=>{writing=true;if(failAt&&staged.length+1===failAt)throw Error('synthetic private storage failure');staged.push({kind,path:r.path,data:clone(data)});};
      const value=await callback({get:async r=>{assert.equal(writing,false);if(hook)await hook(r.path);return snapshot(r.path);},
        create:(r,data)=>stage('create',r,data),set:(r,data)=>stage('set',r,data),update:(r,data)=>stage('update',r,data)});
      return {value,staged};
    }
    if(retry){retry=false;await attempt();} // Simulated SDK callback retry, no first commit.
    const {value,staged}=await attempt(),next=new Map([...docs].map(([p,r])=>[p,clone(r)]));
    for(const {kind,path,data}of staged){if(kind==='create')assert.equal(next.has(path),false);if(kind==='update')assert.equal(next.has(path),true);
      const target=kind==='update'?{...next.get(path)}:{};
      for(const [k,v]of Object.entries(data))target[k]=v?.syntheticIncrement===1?(next.get(path)?.[k]||0)+1:v;
      next.set(path,target);
    }
    // Preserve the canonical profile object to permit explicit revocation hooks.
    for(const [p,r]of next)if(p!=='users/'+base.uid)docs.set(p,r);
    if(staged.length){commits++;writes+=staged.length;}
    if(loseAck&&staged.length){loseAck=false;throw Error('synthetic lost acknowledgement');}
    return value;
  }};
  const options={...base.options,db,increment:()=>({syntheticIncrement:1}),timestampFromMillis:ms=>({toDate:()=>new Date(ms)})};
  return {...base,db,payload,confirmation,sessionPath,options,make:()=>source.createSensitivePayrollFlow(options),
    submit:()=>({data:clone(payload)}),commits:()=>commits,writes:()=>writes,failAt:n=>failAt=n,loseAck:()=>loseAck=true,retryOnce:()=>retry=true,onRead:f=>hook=f};
}

export function payrollCrewFixture(){
  const f=payrollFlowFixture();f.docs.delete('sensitivePayrollForms/payroll-1');f.docs.delete(f.sessionPath);
  const users=new Map([[f.uid,f.user]]),auths=new Map([[f.uid,f.auth]]);
  for(const role of ['foreman','office','admin','employee']){
    const uid='crew-'+role,email=role+'@example.invalid';
    users.set(uid,{...structuredClone(f.user),uid,email});
    auths.set(uid,{uid,token:{...structuredClone(f.auth.token),email}});
    f.docs.set('users/'+uid,{uid,email,role,accessLevel:role,accountState:'active',disabled:false});
  }
  f.docs.set('projects/project-1',{name:'Synthetic Project',status:'active',memberUids:[],foremanUids:['crew-foreman']});
  f.options.authApi={getUser:async uid=>{assert.ok(users.has(uid));return structuredClone(users.get(uid));}};
  const createBody={projectId:'project-1',workDate:new Date().toISOString().slice(0,10),creationSecret:'c'.repeat(64),idempotencyKey:'crew-create-1',correlationId:'crew-create-correlation-1'};
  return {...f,users,auths,createBody,createRequest:uid=>({auth:structuredClone(auths.get(uid||'crew-foreman')),data:structuredClone(createBody)}),
    grant:uid=>f.docs.set('sensitiveCrewWriteGrants/'+uid,{uid,permission:'crew-payroll-write-v1',enabled:true,approvedByUid:'synthetic-approver',approvalId:'synthetic-approval-1'}),
    async start(){const result=await f.make().createPayrollCrewSessionV1(this.createRequest());const payload={...f.payload,token:result.token};return {...result,payload};}};
}
