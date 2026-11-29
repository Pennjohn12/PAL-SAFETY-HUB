'use strict';

const {verifyLinkedFieldRecordReceipts}=require('./linked-field-record-receipts');
const {createLinkedFieldFactsReader}=require('./linked-field-facts-reader');
const {snapshotLinkedFieldAuth,snapshotLinkedFieldEmployee}=require('./linked-field-snapshot-providers');
const {normalizeLinkedFieldProject}=require('./linked-field-project-normalizer');
const {createLinkedFieldHistoryPolicy}=require('./linked-field-history-policy');
const ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/;
const DOC=/^(?:users|employeeIdentityLinks|employeeIdentityClaims|employees|newHireIntakes)\/[A-Za-z0-9:_-]{1,128}(?![\s\S])/;
const PROJECT=/^projects\/[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const QUERIES=new Set(['employees:emailCanonical','newHireIntakes:emailCanonical','employeeIdentityLinks:authUid','employeeIdentityLinks:employeeId']);
const deny=()=>{throw Error('LINKED_FIELD_READ_DENIED');};
function exact(value,keys){
  if(!value||typeof value!=='object'||Array.isArray(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value))
    ||Reflect.ownKeys(value).length!==keys.length)return deny();
  for(const key of keys){const d=Object.getOwnPropertyDescriptor(value,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();}return value;
}
// UNWIRED exact single-record read, not list/search or a new capability endpoint.
// Reuses canonical trusted facts, snapshots and strict project policy directly.
// No reviewer authority is inferred: an absent provider means reporter-only.
// A provider must read current explicit authorization inside the supplied
// transaction; its third argument is this reader's current verified identity.
// No designation endpoint or role default is introduced by this reader.
function createLinkedFieldHistoryTransaction(options){
  exact(options,['db','authApi','readTimestamp','readIncidentReviewerDecision']);
  const {db,authApi,readTimestamp,readIncidentReviewerDecision}=options;
  if(!db||typeof db.runTransaction!=='function'||typeof db.doc!=='function'||typeof db.collection!=='function'
    ||!authApi||typeof authApi.getUser!=='function'||(readIncidentReviewerDecision!==null&&typeof readIncidentReviewerDecision!=='function'))return deny();
  const policy=createLinkedFieldHistoryPolicy({readTimestamp});
  return Object.freeze({get:async(body,serverActorUid)=>{
    try{
      exact(body,['projectId','submissionId']);
      if(typeof serverActorUid!=='string'||!UID.test(serverActorUid)||typeof body.projectId!=='string'||!ID.test(body.projectId)
        ||typeof body.submissionId!=='string'||!/^s_[0-9a-f]{64}(?![\s\S])/.test(body.submissionId))return deny();
      // Do not retain a mutable caller selector across awaits/retries.
      const request=Object.freeze({projectId:body.projectId,submissionId:body.submissionId});
      return await db.runTransaction(async transaction=>{
        const snap=await transaction.get(db.doc('projects/'+request.projectId+'/fieldForms/'+request.submissionId));
        if(!snap||snap.exists!==true||typeof snap.data!=='function')return deny();
        const record=snap.data(),type=Object.getOwnPropertyDescriptor(record,'formType');
        if(!type?.enumerable||!Object.hasOwn(type,'value')||typeof type.value!=='string')return deny();
        const facade=Object.freeze({get:async path=>{
          if(typeof path!=='string'||(!DOC.test(path)&&!PROJECT.test(path)))return deny();
          const row=await transaction.get(db.doc(path));if(!row||typeof row.exists!=='boolean')return deny();
          if(!row.exists)return null;if(typeof row.data!=='function')return deny();return row.data();
        },countMatches:async(collection,field,value,cap)=>{
          if(!QUERIES.has(collection+':'+field)||cap!==2||typeof value!=='string'||value.length<1||value.length>254)return deny();
          const rows=await transaction.get(db.collection(collection).where(field,'==',value).limit(2));
          if(!rows||!Number.isInteger(rows.size)||rows.size<0||rows.size>2)return deny();return rows.size;
        }});
        const facts=await createLinkedFieldFactsReader({tx:facade,authApi,snapshotAuth:snapshotLinkedFieldAuth,
          snapshotEmployee:snapshotLinkedFieldEmployee,normalizeProject:normalizeLinkedFieldProject})({actorUid:serverActorUid,
            projectId:request.projectId,formType:type.value});
        const bound=Object.getOwnPropertyDescriptor(record,'binding');
        if(!bound?.enumerable||!Object.hasOwn(bound,'value')||!bound.value||typeof bound.value!=='object')return deny();
        const owner=Object.getOwnPropertyDescriptor(bound.value,'authUid');
        if(!owner?.enumerable||!Object.hasOwn(owner,'value'))return deny();
        let reviewerDecision=null;
        if(type.value==='incident-report'&&owner.value!==serverActorUid&&readIncidentReviewerDecision!==null){
          reviewerDecision=await readIncidentReviewerDecision(Object.freeze({actorUid:serverActorUid,
            projectId:request.projectId,submissionId:request.submissionId,action:'incident-read'}),transaction,
            Object.freeze({authUid:serverActorUid,employeeId:facts.identityFacts.link.employeeId,linkVersion:facts.identityFacts.link.version}));
        }
        const decision=policy({serverActorUid,request,identityFacts:facts.identityFacts,project:facts.project,record,reviewerDecision});
        if(decision.allowed!==true)return deny();
        await verifyLinkedFieldRecordReceipts({transaction,db,record,submissionId:request.submissionId,readTimestamp});
        return decision.view;
      },{maxAttempts:3});
    }catch{return deny();}
  }});
}
module.exports={createLinkedFieldHistoryTransaction};
