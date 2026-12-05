// In-memory transaction/Auth ports only. Not SDK, rule or HTTP acceptance.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {createSensitivePayrollReviewService}=require('../../functions/sensitive-payroll-review-service');
export function payrollReviewFixture(){
  const uid='reviewer-1',email='reviewer@example.invalid',now=()=>1000;
  const profile={uid,email,role:'office',accessLevel:'office',accountState:'active',disabled:false,sensitiveVaultAccess:true};
  const user={uid,email,disabled:false,emailVerified:true,tokensValidAfterTime:new Date(0).toISOString(),multiFactor:{enrolledFactors:[{uid:'factor-1',factorId:'phone'}]}};
  const auth={uid,token:{email,email_verified:true,auth_time:950,iat:950,exp:2000,firebase:{sign_in_second_factor:'phone',second_factor_identifier:'factor-1'}}};
  const payroll={formKey:'daily-payroll',projectId:'project-1',workDate:'2026-10-31',documentData:{date:'2026-10-31',jobNumber:'SYNTHETIC',foreman:'Synthetic Foreman',weekOf:'',address:'Synthetic',printedName:'',dateSigned:'',signature:'',
    rows:[{row:1,workerName:'Synthetic Worker',luNumber:'Test Local',ssnLast4:'0000',role:'',timeIn:'07:30',timeOut:'',regularHours:'',overtimeHours:'',totalHours:'',signature:'Synthetic Worker',source:'daily-access',dailyAccessSubmissionId:'a'.repeat(64)}],
    totals:{regularHours:0,overtimeHours:0,totalHours:0},dailyAccessMaster:true,notes:'Synthetic protected notes'}};
  const docs=new Map([['users/'+uid,profile],['sensitivePayrollForms/payroll-1',payroll]]);let writes=0,hook=null,settled=null,failAudit=false,mode='enabled',authHook=null;
  const clone=v=>v===undefined?undefined:structuredClone(v);
  const snap=p=>({exists:docs.has(p),data:()=>clone(docs.get(p))});
  const db={doc:p=>({path:p,get:async()=>{if(hook)hook(p);return snap(p);}}),runTransaction:async(callback,options)=>{
    assert.deepEqual(options,{maxAttempts:3});const staged=[];let writing=false;
    const result=await callback({get:async ref=>{assert.equal(writing,false);if(hook)hook(ref.path);return snap(ref.path);},
      create:(ref,value)=>{writing=true;if(failAudit)throw Error('private audit failure');assert.equal(docs.has(ref.path),false);staged.push([ref.path,clone(value)]);},
      set:(ref,value)=>{writing=true;staged.push([ref.path,clone(value)]);}});
    for(const [p,r]of staged){docs.set(p,r);writes++;}if(settled)settled(staged);return result;
  }};
  const options={db,authApi:{getUser:async id=>{assert.equal(id,uid);if(authHook)authHook();return clone(user);}},now,readActivationMode:()=>mode,serverTimestamp:()=>({syntheticSentinel:true})};
  return {uid,profile,user,auth,payroll,docs,options,make:()=>createSensitivePayrollReviewService(options),
    request:()=>({auth:clone(auth),data:{payrollId:'payroll-1',purpose:'Synthetic payroll processing',correlationId:'payroll-review-correlation-1'}}),
    audits:()=>[...docs].filter(([p])=>p.startsWith('sensitiveVaultAuditEvents/')).map(([,r])=>r),writes:()=>writes,
    onRead:f=>hook=f,onSettled:f=>settled=f,onAuth:f=>authHook=f,setMode:value=>mode=value,failAudit:()=>failAudit=true};
}
