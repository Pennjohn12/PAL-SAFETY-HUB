'use strict';
const {createHash}=require('node:crypto');
const {copyDailySafetyRevisionDocument}=require('./daily-safety-revision-policy');
const VERSION='daily-safety-revision-signoff-v1',HEX=/^[a-f0-9]{64}(?![\s\S])/,ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const deny=()=>{throw Error('DAILY_SAFETY_REVISION_SIGNOFF_DENIED');};
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return deny();
  return Object.fromEntries(keys.map(k=>{
    const d=Object.getOwnPropertyDescriptor(value,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return [k,d.value];
  }));
}
function list(value,max){
  if(!Array.isArray(value)||Object.getPrototypeOf(value)!==Array.prototype||value.length>max||Reflect.ownKeys(value).length!==value.length+1)return deny();
  return Array.from({length:value.length},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(value,String(i));if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return d.value;
  });
}
function text(value,max){if(typeof value!=='string'||value.length>max)return deny();return value;}
function frozen(value){if(value&&typeof value==='object'){for(const v of Object.values(value))frozen(v);Object.freeze(value);}return value;}
// Pure checklist, NOT identity authority. Names label immutable positional
// slots; they never select a UID, authorize a signer or collapse namesakes.
function prepareDailySafetyRevisionSignoff(revision){try{
  const r=exact(revision,['revisionId','projectId','parentFingerprint','formKey','documentData']);
  if(!ID.test(text(r.revisionId,128))||!ID.test(text(r.projectId,128))||!HEX.test(text(r.parentFingerprint,64))
    ||!['daily-safety-meeting','ai-daily-safety'].includes(r.formKey))return deny();
  const data=copyDailySafetyRevisionDocument(r.documentData);
  if(data.supervisor_signature!==''||data.supervisor_date!==''||(data.signIns||[]).some(s=>s.signature!==''))return deny();
  const slots=[{slotId:'supervisor',kind:'supervisor',displayName:data.supervisor_printed_name||''}];
  for(const [i,row]of (data.signIns||[]).entries()){
    if(!row.printName.trim())continue; // Blank form rows are not listed people.
    slots.push({slotId:'attendee:'+i,kind:'attendee',displayName:row.printName});
  }
  const revisionFingerprint=createHash('sha256').update(JSON.stringify({policyVersion:VERSION,...r,documentData:data})).digest('hex');
  return frozen({policyVersion:VERSION,revisionFingerprint,slots});
}catch{return deny();}}
// Assesses ONLY shape/coverage of a future server reader's normalized evidence.
// It never certifies signature authenticity, current signer eligibility,
// receipt provenance/time or persistence, and NEVER authorizes completion.
// No browser request or legacy name/signature array may substitute that reader.
function assessDailySafetyRevisionSignoff(revision,evidence){try{
  const plan=prepareDailySafetyRevisionSignoff(revision),required=new Set(plan.slots.map(s=>s.slotId)),seen=new Set();
  for(const value of list(evidence,151)){
    const r=exact(value,['slotId','revisionFingerprint','actorUid','signature','confirmed']);
    if(!required.has(r.slotId)||seen.has(r.slotId)||r.revisionFingerprint!==plan.revisionFingerprint
      ||!(/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/).test(text(r.actorUid,128))
      ||!text(r.signature,200000).trim()||r.confirmed!==true)return deny();
    seen.add(r.slotId);
  }
  const missingSlotIds=plan.slots.filter(s=>!seen.has(s.slotId)).map(s=>s.slotId);
  return frozen({policyVersion:VERSION,revisionFingerprint:plan.revisionFingerprint,missingSlotIds,
    allRequiredEvidencePresent:missingSlotIds.length===0,authorizesCompletion:false});
}catch{return deny();}}
module.exports={prepareDailySafetyRevisionSignoff,assessDailySafetyRevisionSignoff};
