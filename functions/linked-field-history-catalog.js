'use strict';
const {createHash}=require('node:crypto');
const {bindLinkedFieldSessionAuth}=require('./linked-field-session-service');
const {createLinkedFieldFactsReader}=require('./linked-field-facts-reader');
const {snapshotLinkedFieldAuth,snapshotLinkedFieldEmployee}=require('./linked-field-snapshot-providers');
const {normalizeLinkedFieldProject}=require('./linked-field-project-normalizer');
const {decideLinkedProjectAccess}=require('./linked-project-policy');
const {createLinkedFieldHistoryTransaction}=require('./linked-field-history-transaction');
const {createIncidentReviewerDecisionReader}=require('./incident-reviewer-access');
const {createLinkedFieldTimestampProviders}=require('./linked-field-submission-production-binding');
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const SUB=/^s_[0-9a-f]{64}(?![\s\S])/;
const HEX=/^[0-9a-f]{64}(?![\s\S])/;
const FORMS=Object.freeze(['harness-checklist','scissor-lift-inspection','scaffold-checklist',
  'decon-setup-checklist','ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist']);
const STATES=Object.freeze(['completed','completed-with-defects']);
const SCOPES=Object.freeze(['mine','project-completed','incident-review']);
const CAP=20;
const DOC=/^(?:users|employeeIdentityLinks|employeeIdentityClaims|employees|newHireIntakes|projects)\/[A-Za-z0-9:_-]{1,128}(?![\s\S])/;
const COUNTS=new Set(['employees:emailCanonical','newHireIntakes:emailCanonical','employeeIdentityLinks:authUid','employeeIdentityLinks:employeeId']);
const deny=()=>{throw Object.assign(Error('Linked field history is unavailable.'),{code:'permission-denied'});};
function own(value,key){
  const d=value&&typeof value==='object'?Object.getOwnPropertyDescriptor(value,key):null;
  if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return d.value;
}
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return deny();
  return Object.fromEntries(keys.map(k=>[k,own(value,k)]));
}
function selector(value){
  const v=exact(value,['projectId','scope','after']);
  if(typeof v.projectId!=='string'||!ID.test(v.projectId)||!SCOPES.includes(v.scope)||
    v.after!==null&&(typeof v.after!=='string'||!(v.scope==='incident-review'?HEX:SUB).test(v.after)))return deny();
  return Object.freeze(v);
}
function factsPort(db,transaction){return Object.freeze({get:async path=>{
  if(typeof path!=='string'||!DOC.test(path))return deny();
  const row=await transaction.get(db.doc(path));if(!row||typeof row.exists!=='boolean')return deny();
  if(!row.exists)return null;if(typeof row.data!=='function')return deny();return row.data();
},countMatches:async(collection,field,value,cap)=>{
  if(!COUNTS.has(collection+':'+field)||cap!==2||typeof value!=='string'||!value.length||value.length>254)return deny();
  const rows=await transaction.get(db.collection(collection).where(field,'==',value).limit(2));
  if(!Number.isInteger(rows?.size)||rows.size<0||rows.size>2)return deny();return rows.size;
}});}
function grantKey(projectId,submissionId,reviewerUid){
  return createHash('sha256').update(JSON.stringify(['incident-reviewer-access-v1','grant',projectId,submissionId,reviewerUid])).digest('hex');
}

// UNWIRED, server-only bounded catalog, NOT a legacy collection/backup/search
// replacement by itself. Three explicit streams avoid reading private drafts
// or unassigned incidents as a project-wide discovery mechanism. Cursors are
// only document IDs inside the selected project/actor-constrained stream, not
// authority or snapshot tokens. No count/hidden-row metadata/payload/names.
// Each candidate is exact-read and authorized by the actual history/receipt/
// reviewer/session policies in this SAME outer transaction. Any candidate
// failure aborts the entire page: no partial result or silent corruption skip.
function createLinkedFieldHistoryCatalog(options){
  const v=exact(options,['db','authApi','Timestamp','FieldValue','now','readActivationMode']);
  if(typeof v.db?.runTransaction!=='function'||typeof v.db?.doc!=='function'||typeof v.db?.collection!=='function'||
    typeof v.authApi?.getUser!=='function'||typeof v.now!=='function'||typeof v.readActivationMode!=='function')return deny();
  const gate=()=>requireEmployeeLinkActivation(v.readActivationMode());
  return Object.freeze({list:async request=>{
    try{
      const a=Object.getOwnPropertyDescriptor(request??{},'auth');
      if(!a?.enumerable||!Object.hasOwn(a,'value')||!a.value)throw Object.assign(Error('Authentication required.'),{code:'unauthenticated'});
      gate();
      const {auth,authApi}=bindLinkedFieldSessionAuth(a.value,v.authApi,v.now),r=selector(own(request,'data'));
      const {readTimestamp}=createLinkedFieldTimestampProviders(v);
      const result=await v.db.runTransaction(async transaction=>{
        gate();
        // Authorization is required even for empty pages and forged cursors;
        // Auth/project/identity/uniqueness are re-read on EVERY outer retry.
        const facts=await createLinkedFieldFactsReader({tx:factsPort(v.db,transaction),authApi,
          snapshotAuth:snapshotLinkedFieldAuth,snapshotEmployee:snapshotLinkedFieldEmployee,
          normalizeProject:normalizeLinkedFieldProject})({actorUid:auth.uid,projectId:r.projectId,formType:'incident-report'});
        gate();
        const permission=decideLinkedProjectAccess({...facts,request:{projectId:r.projectId,action:'project-get',formKey:null}});
        if(permission.allowed!==true||permission.binding.authUid!==auth.uid)return deny();
        const collection=r.scope==='incident-review'?'incidentReviewerGrants':'projects/'+r.projectId+'/fieldForms';
        let query=v.db.collection(collection);
        if(r.scope==='mine')query=query.where('binding.authUid','==',auth.uid);
        else if(r.scope==='project-completed')query=query.where('formType','in',FORMS).where('completion.state','in',STATES);
        else query=query.where('projectId','==',r.projectId).where('reviewerUid','==',auth.uid).where('state','==','active');
        query=query.orderBy('__name__','asc');if(r.after!==null)query=query.startAfter(r.after);
        const page=await transaction.get(query.limit(CAP));
        gate();
        if(!page||!Number.isInteger(page.size)||page.size<0||page.size>CAP||!Array.isArray(page.docs)||
          page.docs.length!==page.size||Reflect.ownKeys(page.docs).length!==page.size+1)return deny();
        // This facade does NOT start nested transactions: the canonical reader
        // executes against the already-open outer transaction on every call.
        const boundDb={doc:path=>v.db.doc(path),collection:path=>v.db.collection(path),
          runTransaction:callback=>callback(transaction)};
        const reader=createLinkedFieldHistoryTransaction({db:boundDb,authApi,readTimestamp,
          readIncidentReviewerDecision:createIncidentReviewerDecisionReader({db:boundDb,readTimestamp})});
        const items=[],seen=new Set();let previous=r.after;
        for(const row of page.docs){
          const id=row?.id;
          if(typeof id!=='string'||!(r.scope==='incident-review'?HEX:SUB).test(id)||
            row.exists!==true||row.ref?.path!==collection+'/'+id||typeof row.data!=='function'||
            previous!==null&&id<=previous)return deny();
          previous=id;const data=row.data();let submissionId=id;
          if(r.scope==='incident-review'){
            submissionId=own(data,'submissionId');
            if(typeof submissionId!=='string'||!SUB.test(submissionId)||own(data,'projectId')!==r.projectId||
              own(data,'reviewerUid')!==auth.uid||own(data,'state')!=='active'||own(data,'grantId')!==id||
              grantKey(r.projectId,submissionId,auth.uid)!==id)return deny();
          }else if(r.scope==='mine'){
            if(own(own(data,'binding'),'authUid')!==auth.uid)return deny();
          }else if(!FORMS.includes(own(data,'formType'))||!STATES.includes(own(own(data,'completion'),'state')))return deny();
          if(seen.has(submissionId))return deny();seen.add(submissionId);
          const view=await reader.get({projectId:r.projectId,submissionId},auth.uid);
          gate();
          if(r.scope==='project-completed'&&(!FORMS.includes(view.formKey)||!STATES.includes(view.status))||
            r.scope==='incident-review'&&view.formKey!=='incident-report')return deny();
          items.push(Object.freeze({id:view.id,formKey:view.formKey,status:view.status,createdAt:view.createdAt}));
        }
        gate();return Object.freeze({scope:r.scope,items:Object.freeze(items),nextAfter:page.size===CAP?previous:null});
      },{maxAttempts:3});
      // Even a completed read-only transaction may return after activation
      // changes. Do not release its page or cursor under the retired authority.
      gate();return result;
    }catch(error){
      let code;
      try{const d=error&&typeof error==='object'?Object.getOwnPropertyDescriptor(error,'code'):null;
        if(d&&Object.hasOwn(d,'value'))code=d.value;}catch{}
      if(code==='unauthenticated')throw Object.assign(Error('Authentication required.'),{code:'unauthenticated'});
      if(code==='failed-precondition')throw Object.assign(Error('Employee-link state is not eligible.'),{code:'failed-precondition'});
      return deny();
    }
  }});
}
module.exports={createLinkedFieldHistoryCatalog};
