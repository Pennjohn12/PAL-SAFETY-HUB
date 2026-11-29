'use strict';
const {bindLinkedFieldSessionAuth}=require('./linked-field-session-service');
const {createPrivilegedAuthPolicy}=require('../functions-employee-link/privileged-auth-policy');
const {normalizeLinkedFieldProject}=require('./linked-field-project-normalizer');
const {canonicalEmail}=require('./employee-link-policy');
const {createDailySafetyRevisionSignoffReader}=require('./daily-safety-revision-signoff-reader');
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const {readDailySafetyCompletionEvidence,own,exact,scalar,canonical,timestamp,notBefore,readRow,hash}=require('./daily-safety-revision-completion-evidence');
const VERSION='daily-safety-revision-completion-v1',ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/,HEX=/^[a-f0-9]{64}(?![\s\S])/,KEY=/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/;
const deny=()=>{throw Object.assign(Error('Daily safety completion is unavailable.'),{code:'permission-denied'});};
// INACTIVE explicit finalization. Immutable terminal overlay + operation/audit;
// NEVER rewrites the original or unsigned revision, promotes a shape checklist,
// auto-finalizes on signature, or exposes a default endpoint/history fallback.
function createDailySafetyRevisionCompletionService(options){
  const v=exact(options,['db','authApi','now','readActivationMode','serverTimestamp','readTimestamp','canUseLegacyFieldForm']);
  if(typeof v.db?.runTransaction!=='function'||typeof v.serverTimestamp!=='function')return deny();
  const {serverTimestamp,...readOptions}=v,reader=createDailySafetyRevisionSignoffReader(readOptions),gate=()=>requireEmployeeLinkActivation(v.readActivationMode());
  async function authority(tx,bound,projectId){
    gate();const uid=bound.auth.uid,[live,profile,p]=await Promise.all([bound.authApi.getUser(uid),readRow(tx,v.db,'users/'+uid),readRow(tx,v.db,'projects/'+projectId)]);
    if(own(profile,'uid')!==uid||own(profile,'accountState')!=='active'||own(profile,'disabled')!==false||canonicalEmail(own(profile,'email'))!==canonicalEmail(own(live,'email')))return deny();
    if(Object.hasOwn(profile,'status')&&own(profile,'status')!=='active')return deny();
    for(const k of ['operationLock','factorOperationLock'])if(Object.hasOwn(profile,k)&&own(profile,k)!==null)return deny();
    const project=normalizeLinkedFieldProject(p,projectId),role=own(profile,'role');if(own(profile,'accessLevel')!==role)return deny();
    if(role==='foreman'){if(!project.foremanUids.includes(uid))return deny();}
    else if(role==='office'||role==='admin'){
      if(!project.memberUids.includes(uid)&&!project.foremanUids.includes(uid))return deny();
      const policy=createPrivilegedAuthPolicy({readProfile:async()=>profile,authApi:bound.authApi,nowSeconds:v.now});
      const fresh=await policy.requireFreshMfa({auth:bound.auth});if(fresh.uid!==uid||fresh.role!==role)return deny();
    }else return deny();gate();
  }
  async function execute(kind,request){try{
    gate();const bound=bindLinkedFieldSessionAuth(own(request,'auth'),v.authApi,v.now);
    const d=exact(own(request,'data'),['projectId','revisionId','expectedRevisionFingerprint','correlationId','idempotencyKey']);
    const r=Object.freeze({projectId:scalar(d.projectId,ID),revisionId:scalar(d.revisionId,/^r_[a-f0-9]{64}(?![\s\S])/),
      expectedRevisionFingerprint:scalar(d.expectedRevisionFingerprint,HEX),correlationId:scalar(d.correlationId,KEY),idempotencyKey:scalar(d.idempotencyKey,KEY)});
    const selector=Object.freeze({projectId:r.projectId,revisionId:r.revisionId,slotId:'supervisor'});
    const result=await v.db.runTransaction(async tx=>{
      gate();await authority(tx,bound,r.projectId);
      const context=await reader.readStoredRevisionContextInTransaction(tx,bound.auth,selector);
      if(context.plan.revisionFingerprint!==r.expectedRevisionFingerprint)return deny();
      const evidence=await readDailySafetyCompletionEvidence({tx,...readOptions,context});
      if(evidence===null){await authority(tx,bound,r.projectId);return Object.freeze({status:'held-incomplete-signoff'});}
      const completionId=hash([VERSION,'revision',r.projectId,r.revisionId]),operationId=hash([VERSION,'operation',bound.auth.uid,r.idempotencyKey]);
      const response={status:'revision-completed',completionId,revisionId:r.revisionId,correlationId:r.correlationId};
      const common={schemaVersion:VERSION,operationId,requestFingerprint:hash([VERSION,bound.auth.uid,r]),correlationId:r.correlationId};
      const expected={completion:{...common,completionId,projectId:r.projectId,revisionId:r.revisionId,revisionFingerprint:r.expectedRevisionFingerprint,
        parentFingerprint:context.revision.parentFingerprint,finalizedBy:bound.auth.uid,signatures:evidence},operation:{...common,result:response},
        audit:{...common,event:'daily-safety-revision-completed',actorHash:hash([VERSION,bound.auth.uid]),projectHash:hash([VERSION,r.projectId]),
          revisionId:r.revisionId,revisionFingerprint:r.expectedRevisionFingerprint,completionId,evidenceFingerprint:hash(canonical(evidence))}};
      const paths={completion:'dailySafetyRevisionCompletions/'+completionId,operation:'dailySafetyRevisionCompletionOperations/'+operationId,audit:'dailySafetyRevisionCompletionAudits/'+operationId};
      const keys=Object.keys(paths),rows=await Promise.all(keys.map(k=>readRow(tx,v.db,paths[k]))),exists=rows.some(row=>row!==null);
      if(exists){
        if(rows.some(row=>row===null))return deny();let shared;
        for(const [i,k]of keys.entries()){
          const row=exact(rows[i],[...Object.keys(expected[k]),'createdAt']),time=timestamp(v.readTimestamp,row.createdAt),{createdAt,...fields}=row;
          if(canonical(fields)!==canonical(expected[k])||(shared!==undefined&&canonical(shared)!==canonical(time))
            ||!notBefore(time,context.revisionCreatedAt)||evidence.some(e=>!notBefore(time,e.signedAt)))return deny();shared=time;
        }
      }else if(kind==='reconcile')return deny();
      // Current external Auth is not cached across ledger awaits or native
      // transaction retries. No signer session/JWT is manufactured for peers.
      const currentContext=await reader.readStoredRevisionContextInTransaction(tx,bound.auth,selector);
      if(canonical(currentContext)!==canonical(context))return deny();
      const current=await readDailySafetyCompletionEvidence({tx,...readOptions,context:currentContext});
      if(current===null||canonical(current)!==canonical(evidence))return deny();
      await authority(tx,bound,r.projectId);gate();
      if(!exists){const createdAt=serverTimestamp();if(!createdAt||typeof createdAt!=='object'||typeof tx.create!=='function')return deny();
        for(const k of keys)tx.create(v.db.doc(paths[k]),{...expected[k],createdAt});gate();}
      return Object.freeze(response);
    },{maxAttempts:3});gate();await bound.authApi.getUser(bound.auth.uid);gate();return result;
  }catch{return deny();}}
  return Object.freeze({finalizeRevision:request=>execute('finalize',request),reconcileRevisionCompletion:request=>execute('reconcile',request)});
}
module.exports={createDailySafetyRevisionCompletionService};
