// Inactive source composition only: no SDK loading, evaluation or adoption.
import {createHash} from 'node:crypto';
import {buildSensitiveSeparationCandidate} from './package6-sensitive-separation-candidate.mjs';
const hash=source=>createHash('sha256').update(source).digest('hex');
function once(source,before,after){if(source.split(before).length!==2)throw Error('P6_FLOW_SOURCE_DRIFT');return source.replace(before,()=>after);}
function slice(source,start,end){const a=source.indexOf(start),b=source.indexOf(end,a+start.length);if(a<0||b<=a)throw Error('P6_FLOW_SOURCE_DRIFT');return source.slice(a,b);}
export function buildPayrollFlowCandidate(){
  const prior=buildSensitiveSeparationCandidate();
  let submit=slice(prior.backend,'exports.submitDailyAccess =','exports.updateDailyAccessSubmission =');
  // The writer must produce the same schema the reviewer accepts, before ANY
  // writes are queued. This also rejects a session pointing at another project.
  submit=once(submit,'    const nowText = new Date().toISOString();',
    `    const payrollItems=formDocs.filter(item=>item.form.key==='payroll');
    if(payrollItems.length!==1)throw new HttpsError('failed-precondition','Protected payroll is unavailable.');
    const payrollItem=payrollItems[0];
    copyPayrollReviewRecord(payrollItem.ref.id,payrollItem.data);
    if(payrollItem.data.projectId!==session.projectId||payrollItem.data.workDate!==session.workDate)throw new HttpsError('failed-precondition','Protected payroll is unavailable.');
    const nowText = new Date().toISOString();`);
  submit=once(submit,'      transaction.update(item.ref, { documentData,',
    "      if(item.form.key==='payroll')copyPayrollReviewRecord(item.ref.id,{...item.data,documentData});\n      transaction.update(item.ref, { documentData,");
  // A replay is confirmed only if both atomic records and the private payroll
  // row still agree. Do not repair missing/conflicting records or claim success.
  submit=once(submit,"    if (gate.outcome === 'replay') return;",`    if (gate.outcome === 'replay') {
      const ordinary=await transaction.get(ordinarySubmissionRef);
      const raw=await transaction.get(submissionRef);
      if(!ordinary.exists||!raw.exists)throw new HttpsError('failed-precondition','Protected payroll is unavailable.');
      const projection=ordinaryCrewCheckin(raw.data());
      if(!isDeepStrictEqual(ordinary.data(),projection))throw new HttpsError('failed-precondition','Protected payroll is unavailable.');
      const payroll=(gate.session.forms||[]).filter(form=>form.key==='payroll');
      if(payroll.length!==1)throw new HttpsError('failed-precondition','Protected payroll is unavailable.');
      const snap=await transaction.get(db.collection('sensitivePayrollForms').doc(payroll[0].formId));
      if(!snap.exists)throw new HttpsError('failed-precondition','Protected payroll is unavailable.');
      const record=copyPayrollReviewRecord(payroll[0].formId,snap.data());
      const rows=record.documentData.rows.filter(row=>row.dailyAccessSubmissionId===confirmation);
      if(record.projectId!==gate.session.projectId||record.workDate!==gate.session.workDate||rows.length!==1||rows[0].ssnLast4!==submission.last4Ssn||rows[0].workerName!==submission.employeeName||rows[0].signature!==submission.signature||rows[0].luNumber!==submission.unionLocal||rows[0].timeIn!==submission.timeIn)throw new HttpsError('failed-precondition','Protected payroll is unavailable.');
      return;
    }`);
  // Standalone factory shares the exact DB across the existing capability writer
  // and protected reviewer. It initializes no SDK and registers no live exports.
  const source=`'use strict';
const crypto=require('node:crypto');
const {isDeepStrictEqual}=require('node:util');
const {ordinaryCrewCheckin,isSensitiveOrdinaryRecord}=require('./sensitive-ordinary-projection');
const {normalizeDailyAccessSubmission,dailyAccessReceiptId,evaluateDailyAccessTransaction}=require('./public-capability-policy');
const {copyPayrollReviewRecord}=require('./sensitive-payroll-review-policy');
const {createSensitivePayrollReviewService}=require('./sensitive-payroll-review-service');
const {createSensitivePayrollCrewService}=require('./sensitive-payroll-crew-service');
function createSensitivePayrollFlow(options){
  const {db,authApi,now,readActivationMode,serverTimestamp,increment}=options;
  if(typeof readActivationMode!=='function'||typeof increment!=='function')throw Error('P6_FLOW_DENIED');
  const gate=()=>{if(readActivationMode()!=='enabled')throw Object.assign(Error('Protected payroll is unavailable.'),{code:'failed-precondition'});};
  const admin={firestore:{FieldValue:{serverTimestamp,increment}}};
  class HttpsError extends Error {constructor(code,message){super(message);this.code=code;}}
  const exports={};
  const onCall=(_,handler)=>async request=>{gate();try{const result=await handler(request);gate();return result;}catch(error){
    // No provider messages, private payloads or raw errors cross this boundary.
    const code=Object.getOwnPropertyDescriptor(error??{},'code')?.value;
    throw new HttpsError(['permission-denied','failed-precondition','invalid-argument','already-exists','resource-exhausted','not-found','deadline-exceeded'].includes(code)?code:'unavailable','Protected payroll is unavailable.');
  }};
${submit}
  const reviewer=createSensitivePayrollReviewService({db,authApi,now,readActivationMode,serverTimestamp});
  const crew=createSensitivePayrollCrewService(options);
  return Object.freeze({createPayrollCrewSessionV1:crew.createCrew,recordPayrollCheckoutV1:crew.checkout,submitDailyAccess:exports.submitDailyAccess,getSensitivePayrollReviewV1:request=>reviewer.readPayroll(request)});
}
module.exports={createSensitivePayrollFlow};
`;
  return Object.freeze({source,rules:prior.rules,hashes:Object.freeze({source:hash(source),rules:hash(prior.rules)}),
    state:'INACTIVE_SOURCE_ONLY_NO_ENDPOINT_SDK_OR_DEPLOYMENT'});
}
