'use strict';
const {createHash}=require('node:crypto');
const {isDeepStrictEqual}=require('node:util');
const {bindLinkedFieldSessionAuth}=require('./linked-field-session-service');
const {canonicalEmail}=require('./employee-link-policy');
const {normalizeLinkedFieldProject}=require('./linked-field-project-normalizer');
const {copyPayrollReviewRecord}=require('./sensitive-payroll-review-policy');
const {ordinaryCrewCheckin}=require('./sensitive-ordinary-projection');
const fail=()=>{throw Object.assign(Error('Protected crew operation is unavailable.'),{code:'permission-denied'});};
const sha=value=>createHash('sha256').update(value).digest('hex');
const ID=/^[A-Za-z0-9_-]{1,128}$/;
function exact(row,keys){
  if(!row||![Object.prototype,null].includes(Object.getPrototypeOf(row))||Reflect.ownKeys(row).length!==keys.length)return fail();
  return Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(row,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [k,d.value];}));
}
function text(value,pattern=ID){if(typeof value!=='string'||/[\r\n]/.test(value)||!pattern.test(value))return fail();return value;}
async function read(tx,db,path){const s=await tx.get(db.doc(path));return s.exists?s.data():null;}
function payrollMasterId(projectId,workDate){return sha('pal-private-payroll-v1\0'+projectId+'\0'+workDate);}
function time(value){text(value,/^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/);return value;}
function hours(start,end){const minutes=v=>Number(v.slice(0,2))*60+Number(v.slice(3)),diff=minutes(end)-minutes(start);if(diff<=0||diff>1080)return fail();const total=Math.round(diff/60*100)/100,regular=Math.min(8,total);return {regular:regular.toFixed(2),overtime:(Math.round((total-regular)*100)/100).toFixed(2),total:total.toFixed(2)};}
// INACTIVE. No grant-creation API, SDK initialization or default export. The
// transport must supply verified request.auth, never a client auth envelope.
function createSensitivePayrollCrewService({db,authApi,now,readActivationMode,serverTimestamp,timestampFromMillis}){
  const gate=()=>{if(readActivationMode()!=='enabled')return fail();};
  const direct={get:ref=>ref.get()};
  async function authorize(tx,bound,projectId){
    gate();const user=await bound.authApi.getUser(bound.auth.uid),profile=await read(tx,db,'users/'+bound.auth.uid);
    if(!profile||profile.uid!==bound.auth.uid||profile.disabled!==false||profile.accountState!=='active'||(profile.status!==undefined&&profile.status!=='active')||profile.operationLock!=null||profile.factorOperationLock!=null
      ||canonicalEmail(profile.email)!==canonicalEmail(user.email)||profile.role!==profile.accessLevel)return fail();
    const project=await read(tx,db,'projects/'+projectId),normalized=normalizeLinkedFieldProject(project,projectId);
    let authority,approvalId=null,approvedByUid=null;
    if(profile.role==='foreman'&&normalized.foremanUids.includes(bound.auth.uid))authority='assigned-foreman';
    else if(['office','admin'].includes(profile.role)){
      const grant=await read(tx,db,'sensitiveCrewWriteGrants/'+bound.auth.uid);
      const g=exact(grant,['uid','permission','enabled','approvedByUid','approvalId']);
      if(g.uid!==bound.auth.uid||g.permission!=='crew-payroll-write-v1'||g.enabled!==true||g.approvedByUid===bound.auth.uid)return fail();
      text(g.approvedByUid,/^[A-Za-z0-9_:-]{1,128}$/);text(g.approvalId);authority='explicit-uid-grant';approvalId=g.approvalId;approvedByUid=g.approvedByUid;
    }else return fail();
    gate();return {uid:bound.auth.uid,role:profile.role,authority,approvalId,approvedByUid,project};
  }
  async function invoke(kind,request){
    try{
      gate();const envelope=exact(request,['auth','data']),bound=bindLinkedFieldSessionAuth(envelope.auth,authApi,now);
      const keys=kind==='create'?['projectId','workDate','creationSecret','idempotencyKey','correlationId']:['token','submissionId','timeIn','timeOut','expectedVersion','idempotencyKey','correlationId'];
      const body=exact(envelope.data,keys);text(body.idempotencyKey);text(body.correlationId);
      if(kind==='create'){
        text(body.projectId);text(body.workDate,/^\d{4}-\d{2}-\d{2}$/);text(body.creationSecret,/^[a-f0-9]{64}$/);
        if(new Date(body.workDate+'T00:00:00.000Z').toISOString().slice(0,10)!==body.workDate)return fail();
      }else{
        text(body.token,/^[a-f0-9]{48}$/);text(body.submissionId,/^[a-f0-9]{64}$/);time(body.timeIn);time(body.timeOut);
        if(!Number.isSafeInteger(body.expectedVersion)||body.expectedVersion<0||body.expectedVersion>=1000000)return fail();
      }
      const operationId=sha(JSON.stringify(['crew-write-v1',kind,bound.auth.uid,body.idempotencyKey])),operationPath='sensitiveDailyAccessVaults/crewop_'+operationId,auditPath='sensitiveDailyAccessVaults/crewaudit_'+operationId;
      const requestHash=sha(JSON.stringify(keys.map(k=>[k,body[k]])));
      let projectId;
      const result=await db.runTransaction(async tx=>{
        gate();let token=kind==='create'?sha('pal-crew-link-v1\0'+bound.auth.uid+'\0'+body.creationSecret).slice(0,48):body.token;
        const sessionPath='dailyAccessSessions/'+token,session=await read(tx,db,sessionPath);
        projectId=kind==='create'?body.projectId:session?.projectId;text(projectId);
        const actor=await authorize(tx,bound,projectId),prior=await read(tx,db,operationPath),priorAudit=await read(tx,db,auditPath);
        const payrollId=kind==='create'?payrollMasterId(projectId,body.workDate):session?.forms?.find(f=>f.key==='payroll')?.formId;text(payrollId);
        const payrollPath='sensitivePayrollForms/'+payrollId,payroll=await read(tx,db,payrollPath);
        if(prior){
          if(prior.version!==1||prior.actorUid!==actor.uid||prior.kind!==kind||prior.projectId!==projectId||prior.requestHash!==requestHash||prior.auditPath!==auditPath||!priorAudit
            ||priorAudit.operationId!==operationId||priorAudit.actorUid!==actor.uid||priorAudit.requestHash!==requestHash||prior.auditHash!==sha(JSON.stringify(priorAudit.details)))return fail();
          if(!session||!payroll||session.projectId!==projectId||session.forms?.length!==1||session.forms[0].formId!==payrollId)return fail();
          const reviewed=copyPayrollReviewRecord(payrollId,payroll);
          if(reviewed.projectId!==projectId||reviewed.workDate!==session.workDate||priorAudit.details.kind!==kind||priorAudit.details.projectId!==projectId||priorAudit.details.correlationId!==body.correlationId)return fail();
          if(kind==='create'){
            if(session.createdBy!==actor.uid||session.workDate!==body.workDate||!isDeepStrictEqual(prior.result,{status:'crew-created',token,payrollId})
              ||!isDeepStrictEqual(priorAudit.details.changes,{before:null,after:{projectId,workDate:body.workDate,payrollId,sessionHash:sha(token)}}))return fail();
          }else{
            if(!isDeepStrictEqual(prior.result,{status:'checkout-recorded',version:body.expectedVersion+1}))return fail();
            const raw=await read(tx,db,'sensitiveDailyAccessVaults/'+sha(token+'\0'+body.submissionId));
            const ordinary=await read(tx,db,sessionPath+'/submissions/'+body.submissionId);
            if(!raw||!ordinary||!Number.isSafeInteger(raw.checkoutVersion)||raw.checkoutVersion<prior.result.version||!isDeepStrictEqual(ordinary,ordinaryCrewCheckin(raw)))return fail();
            const rows=reviewed.documentData.rows.filter(r=>r.dailyAccessSubmissionId===body.submissionId);
            if(rows.length!==1||rows[0].ssnLast4!==raw.last4Ssn||rows[0].workerName!==raw.employeeName||rows[0].timeIn!==raw.timeIn||rows[0].timeOut!==raw.timeOut)return fail();
            const h=hours(body.timeIn,body.timeOut),after={timeIn:body.timeIn,timeOut:body.timeOut,regularHours:h.regular,overtimeHours:h.overtime,totalHours:h.total,status:'Checked Out'};
            if(priorAudit.details.changes.submissionId!==body.submissionId||priorAudit.details.changes.version!==prior.result.version||!isDeepStrictEqual(priorAudit.details.changes.after,after))return fail();
            if(raw.checkoutVersion===prior.result.version&&Object.entries(after).some(([k,v])=>raw[k]!==v))return fail();
          }
          await authorize(tx,bound,projectId);return prior.result;
        }
        if(priorAudit)return fail();let changes,result,mutation;
        if(kind==='create'){
          if(session)return fail();
          const record={formKey:'daily-payroll',projectId,workDate:body.workDate,documentData:{date:body.workDate,jobNumber:'',foreman:'',weekOf:'',address:'',printedName:'',dateSigned:'',signature:'',rows:[],totals:{regularHours:0,overtimeHours:0,totalHours:0},dailyAccessMaster:true,notes:''}};
          copyPayrollReviewRecord(payrollId,payroll||record);
          if(payroll&&(payroll.projectId!==projectId||payroll.workDate!==body.workDate))return fail();
          const expires=Date.parse(body.workDate+'T12:00:00.000Z')+2*86400000;
          if(!Number.isSafeInteger(expires)||expires<=now()*1000)return fail();
          result={status:'crew-created',token,payrollId};changes={before:null,after:{projectId,workDate:body.workDate,payrollId,sessionHash:sha(token)}};
          mutation=stamp=>{if(!payroll)tx.create(db.doc(payrollPath),record);
            tx.create(db.doc(sessionPath),{token,projectId,projectName:typeof actor.project.name==='string'?actor.project.name.slice(0,160):'',workDate:body.workDate,forms:[{key:'payroll',formId:payrollId}],status:'Active',submissionCount:0,createdBy:actor.uid,createdAt:stamp,expiresAt:timestampFromMillis(expires)});};
        }else{
          if(!session||!payroll||session.forms?.length!==1||session.forms[0].key!=='payroll')return fail();
          const record=copyPayrollReviewRecord(payrollId,payroll);if(record.projectId!==projectId||record.workDate!==session.workDate)return fail();
          const rawPath='sensitiveDailyAccessVaults/'+sha(token+'\0'+body.submissionId),ordinaryPath=sessionPath+'/submissions/'+body.submissionId;
          const raw=await read(tx,db,rawPath),ordinary=await read(tx,db,ordinaryPath);
          if(!raw||!ordinary||raw.confirmation!==body.submissionId||raw.projectId!==projectId||raw.workDate!==session.workDate||!isDeepStrictEqual(ordinary,ordinaryCrewCheckin(raw)))return fail();
          const version=raw.checkoutVersion===undefined?0:raw.checkoutVersion;if(version!==body.expectedVersion)return fail();
          const matches=record.documentData.rows.filter(r=>r.dailyAccessSubmissionId===body.submissionId);if(matches.length!==1||matches[0].ssnLast4!==raw.last4Ssn||matches[0].workerName!==raw.employeeName)return fail();
          const h=hours(body.timeIn,body.timeOut),after={timeIn:body.timeIn,timeOut:body.timeOut,regularHours:h.regular,overtimeHours:h.overtime,totalHours:h.total,status:'Checked Out'};
          const before=Object.fromEntries(Object.keys(after).map(k=>[k,raw[k]]));changes={submissionId:body.submissionId,version:version+1,before,after};
          const documentData={...record.documentData,rows:record.documentData.rows.map(r=>r.dailyAccessSubmissionId===body.submissionId?{...r,...Object.fromEntries(Object.entries(after).filter(([k])=>k!=='status'))}:r)};
          documentData.totals=documentData.rows.reduce((a,r)=>({regularHours:a.regularHours+Number(r.regularHours||0),overtimeHours:a.overtimeHours+Number(r.overtimeHours||0),totalHours:a.totalHours+Number(r.totalHours||0)}),{regularHours:0,overtimeHours:0,totalHours:0});
          copyPayrollReviewRecord(payrollId,{...payroll,documentData});result={status:'checkout-recorded',version:version+1};
          mutation=stamp=>{const updated={...raw,...after,checkoutVersion:version+1,updatedAt:stamp};tx.update(db.doc(rawPath),{...after,checkoutVersion:version+1,updatedAt:stamp});tx.set(db.doc(ordinaryPath),ordinaryCrewCheckin(updated));tx.update(db.doc(payrollPath),{documentData,updatedAt:stamp});};
        }
        // Re-read current account/project/grant BEFORE writes on every retry.
        const current=await authorize(tx,bound,projectId);if(current.uid!==actor.uid||current.role!==actor.role||current.authority!==actor.authority||current.approvalId!==actor.approvalId||current.approvedByUid!==actor.approvedByUid)return fail();
        const stamp=serverTimestamp(),details={kind,projectId,correlationId:body.correlationId,changes},audit={version:1,operationId,actorUid:actor.uid,authority:actor.authority,approvalId:actor.approvalId,approvedByUid:actor.approvedByUid,requestHash,details,occurredAt:stamp};
        mutation(stamp);tx.create(db.doc(auditPath),audit);tx.create(db.doc(operationPath),{version:1,kind,actorUid:actor.uid,projectId,requestHash,auditPath,auditHash:sha(JSON.stringify(details)),result,occurredAt:stamp});return result;
      },{maxAttempts:3});
      await authorize(direct,bound,projectId);gate();return result;
    }catch{return fail();}
  }
  return Object.freeze({createCrew:request=>invoke('create',request),checkout:request=>invoke('checkout',request)});
}
module.exports={createSensitivePayrollCrewService,payrollMasterId};
