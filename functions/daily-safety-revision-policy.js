'use strict';
// Inactive, pure proposal builder. No persistence, export wiring or authority.
// The caller must obtain fresh server authorization and atomically compare the
// parent fingerprint before any future write; this module does not do either.
const {createHash}=require('node:crypto');
const CONTENT=['project_name','date','trade','foreman','items_discussed','tasks_locations','hazard1','control1','hazard2','control2',
  'inspection_hazards','meeting_time','speaker_print_name','supervisor_printed_name','equipment','conditions','foreman_hazard_focus','work_description','notes'];
const KNOWN=new Set([...CONTENT,'supervisor_date','supervisor_signature','languages','signIns','ai_assisted']);
function deny(){throw new Error('DAILY_SAFETY_REVISION_UNAVAILABLE');}
function fields(value){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value)))return deny();
  const result={};for(const key of Reflect.ownKeys(value)){
    const d=Object.getOwnPropertyDescriptor(value,key);
    if(typeof key!=='string'||!d?.enumerable||!Object.hasOwn(d,'value'))return deny();
    Object.defineProperty(result,key,{value:d.value,enumerable:true});
  }return result;
}
function text(value,max=16000){if(typeof value!=='string'||value.length>max)return deny();return value;}
function array(value,max,convert){
  if(!Array.isArray(value)||Object.getPrototypeOf(value)!==Array.prototype)return deny();
  const length=Object.getOwnPropertyDescriptor(value,'length')?.value;
  if(!Number.isSafeInteger(length)||length>max||Reflect.ownKeys(value).length!==length+1)return deny();
  return Array.from({length},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(value,String(i));
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return convert(d.value);
  });
}
function normalize(data){
  const row=fields(data),out={};for(const key of Object.keys(row).sort()){
    if(!KNOWN.has(key))return deny();
    if(key==='languages'){
      out[key]=array(row[key],12,v=>text(v,80));
    }else if(key==='signIns'){
      out[key]=array(row[key],150,v=>{
        const r=fields(v),provenance=['signedAt','source','dailyAccessSubmissionId'];
        if(Object.keys(r).some(k=>!['row','printName','signature',...provenance].includes(k)))return deny();
        if(r.row!==undefined&&(!Number.isSafeInteger(r.row)||r.row<0||r.row>150))return deny();
        const signer={...(r.row!==undefined?{row:r.row}:{}),printName:text(r.printName,300),signature:text(r.signature,200000)};
        if(signer.signature.trim()&&!signer.printName.trim())return deny();
        // Exact existing crew-writer provenance is preserved in the ORIGINAL
        // fingerprint only. It is neither current UID authority nor fresh proof.
        if(provenance.some(k=>Object.hasOwn(r,k))){
          if(!provenance.every(k=>Object.hasOwn(r,k))||r.source!=='daily-access'||!signer.signature.trim()
            ||typeof r.signedAt!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(r.signedAt)
            ||new Date(r.signedAt).toISOString()!==r.signedAt||typeof r.dailyAccessSubmissionId!=='string'
            ||!/^[a-f0-9]{64}(?![\s\S])/.test(r.dailyAccessSubmissionId))return deny();
          Object.assign(signer,{signedAt:r.signedAt,source:r.source,dailyAccessSubmissionId:r.dailyAccessSubmissionId});
        }
        return signer;
      });
    }else if(key==='ai_assisted'){
      if(typeof row[key]!=='boolean')return deny();out[key]=row[key];
    }else out[key]=text(row[key],key==='supervisor_signature'?200000:16000);
  }
  if(Buffer.byteLength(JSON.stringify(out))>400000)return deny();return out;
}
function snapshot(prior){
  const p=fields(prior);
  if(Object.keys(p).sort().join(',')!=='documentData,formKey,id,projectId')return deny();
  if(!['daily-safety-meeting','ai-daily-safety'].includes(p.formKey))return deny();
  for(const id of [p.id,p.projectId])if(typeof id!=='string'||!id.length||id.length>200||id.includes('\\')||/[\/\x00-\x1f]/.test(id))return deny();
  const documentData=normalize(p.documentData);
  if(!documentData.supervisor_signature?.trim()&&!(documentData.signIns||[]).some(r=>r.signature.trim()))return deny();
  return {id:p.id,projectId:p.projectId,formKey:p.formKey,documentData};
}
function copyDailySafetyRevisionChanges(changes){
  try{
    const c=fields(changes),out={};if(!Object.keys(c).length)return deny();
    for(const key of Object.keys(c).sort()){
      if(key==='languages')out[key]=array(c[key],12,v=>text(v,80));
      else{if(!CONTENT.includes(key))return deny();out[key]=text(c[key]);}
    }
    if(Buffer.byteLength(JSON.stringify(out))>400000)return deny();return out;
  }catch{return deny();}
}
function unsigned(data){return {...data,supervisor_signature:'',supervisor_date:'',signIns:(data.signIns||[]).map(r=>{
  const {signedAt,source,dailyAccessSubmissionId,...identity}=r;return {...identity,signature:''};
})};}
function prepareDailySafetyRevisionBase(prior){
  try{
    const p=snapshot(prior),parentFingerprint=createHash('sha256').update(JSON.stringify(p)).digest('hex');
    return {proposalOnly:true,requiresFreshSignoff:true,parentId:p.id,projectId:p.projectId,formKey:p.formKey,parentFingerprint,documentData:unsigned(p.documentData)};
  }catch{return deny();}
}
function createDailySafetyRevisionProposal(prior,changes){
  try{
    const p=snapshot(prior),c=copyDailySafetyRevisionChanges(changes),original=p.documentData;
    const merged=normalize({...original,...c});
    if(JSON.stringify(merged)===JSON.stringify(original))return deny();
    return {...prepareDailySafetyRevisionBase(p),documentData:unsigned(merged)};
  }catch{return deny();}
}
// Strict detached document normalization reused by the inactive signoff plan.
// This is not a trusted signer/receipt reader or a content-completion decision.
function copyDailySafetyRevisionDocument(data){try{return normalize(data);}catch{return deny();}}
module.exports={createDailySafetyRevisionProposal,prepareDailySafetyRevisionBase,copyDailySafetyRevisionChanges,copyDailySafetyRevisionDocument};
