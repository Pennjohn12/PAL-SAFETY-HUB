// Inactive whole-host successor. Preserve every qualified predecessor byte.
// Reuse the existing transaction path for an exact-version, one-attempt consume.
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildDocumentApprovalStatusSource} from './package6-document-approval-status-source.mjs';
const PRIOR='f49e3af3112e8aef2727388a8adf47f174e783c079bbba95ea20bcd5f98dd4ba';
const VAULT='functions-public-intake/sensitive-vault-routes-candidate.js';
const VAULT_PIN='d176ee05b4c59e6c8f9abf8cf5501952aa566d58dea43b86adf8ffdce5b7ea06';
const ENTRY='functions-public-intake/document-journey-host-with-download-lock-candidate.js';
const hash=value=>createHash('sha256').update(value).digest('hex');
const deny=()=>{throw Error('P6_DOCUMENT_DOWNLOAD_LOCK_SOURCE_DENIED');};
function once(source,before,after){if(source.split(before).length!==2)return deny();return source.replace(before,()=>after);}

export function buildDocumentDownloadLockSource(readPrior=buildDocumentApprovalStatusSource){
  const prior=readPrior();if(hash(JSON.stringify(prior))!==PRIOR||hash(prior.files[VAULT])!==VAULT_PIN)return deny();
  let source=prior.files[VAULT];
  source=once(source,'  let approvalRef = null;',`  let approvalRef = null, approvalVersion = null, approvalVersionParts = null, approvalExpiry = null;
  const approvalDenied=()=>{throw new HttpsError('permission-denied','The protected approval is no longer usable.');};
  const approvalStamp=value=>{
    if(!value||Object.getPrototypeOf(value)!==Timestamp.prototype)return approvalDenied();
    const {seconds,nanoseconds}=value;
    if(!Number.isSafeInteger(seconds)||seconds< -62135596800||seconds>253402300799||!Number.isInteger(nanoseconds)||nanoseconds<0||nanoseconds>999999999)return approvalDenied();
    return Object.freeze([seconds,nanoseconds]);
  };
  const approvalUnexpired=()=>{
    const now=Date.now();if(!Number.isSafeInteger(now))return approvalDenied();
    const seconds=Math.floor(now/1000),nanos=(now-seconds*1000)*1000000;
    if(approvalExpiry[0]<seconds||approvalExpiry[0]===seconds&&approvalExpiry[1]<=nanos)return approvalDenied();
  };`);
  source=once(source,'    approvalRef = approved.ref;',`    const approvalRow=approved.data();
    if(approvalRow?.state!=='approved'||approvalRow.intakeId!==intakeId||approvalRow.path!==path||approvalRow.requesterUid!==actor.uid||
      typeof approvalRow.approverUid!=='string'||!/^[A-Za-z0-9_:-]{1,128}$/.test(approvalRow.approverUid)||approvalRow.approverUid===actor.uid||
      Object.hasOwn(approvalRow,'consumedAt'))return approvalDenied();
    approvalStamp(approvalRow.approvedAt);
    approvalExpiry=approvalStamp(approvalRow.expiresAt);
    approvalVersion=approved.updateTime;approvalVersionParts=approvalStamp(approvalVersion);
    approvalRef=approved.ref;
    if(typeof approved.id!=='string'||!/^[A-Za-z0-9_-]{1,180}$/.test(approved.id)||approvalRef?.path!=='sensitiveDownloadApprovals/'+approved.id)return approvalDenied();
    approvalUnexpired();`);
  source=once(source,"  if (approvalRef) await approvalRef.update({ state: 'consumed', consumedAt: FieldValue.serverTimestamp() });",`  if(approvalRef){
    // Reuse the existing transaction capture/witness path. Both the selected
    // approval and current vault state must survive the atomic commit. No retry.
    await requireFreshSensitiveVaultActor(request.auth);
    approvalUnexpired();
    const versionNow=approvalStamp(approvalVersion);
    if(versionNow[0]!==approvalVersionParts[0]||versionNow[1]!==approvalVersionParts[1])return approvalDenied();
    const consumed=await db.runTransaction(async transaction=>{
      const [approvalSnapshot,vaultSnapshot]=await Promise.all([transaction.get(approvalRef),transaction.get(vaultRef(intakeId))]);
      await requireFreshSensitiveVaultActor(request.auth);approvalUnexpired();
      if(!approvalSnapshot.exists||!vaultSnapshot.exists)return approvalDenied();
      const currentVersion=approvalStamp(approvalSnapshot.updateTime),currentApproval=approvalSnapshot.data();
      if(currentVersion[0]!==approvalVersionParts[0]||currentVersion[1]!==approvalVersionParts[1]||currentApproval?.state!=='approved'||
        currentApproval.requesterUid!==actor.uid||currentApproval.intakeId!==intakeId||currentApproval.path!==path)return approvalDenied();
      const currentFiles=vaultSnapshot.data()?.payrollIdFiles;
      const currentRecord=Array.isArray(currentFiles)?currentFiles.find(item=>item?.path===path):null;
      if(!currentRecord||!mayAuthorizeDownload({scanState:currentRecord.malwareScanStatus,recordedIdentity:currentRecord.objectIdentity,currentIdentity,entitled:true,disabled:false,purpose,
        falsePositiveReviewRequired:currentRecord.falsePositiveReviewRequired===true,falsePositiveApproved:currentRecord.falsePositiveApproved===true}))return approvalDenied();
      transaction.update(approvalRef,{state:'consumed',consumedAt:FieldValue.serverTimestamp()});
      return true;
    },{maxAttempts:1});
    if(consumed!==true)return approvalDenied();
    approvalUnexpired();
  }`);
  let host=prior.files[prior.manifest.entry];
  host=once(host,'async runTransaction(callback){gate();const result=await store().runTransaction(async tx=>{',`async runTransaction(callback,options){gate();
      if(options!==undefined){
        if(!options||Object.getPrototypeOf(options)!==Object.prototype||Reflect.ownKeys(options).length!==1||Object.getOwnPropertyDescriptor(options,'maxAttempts')?.value!==1)return unavailable();
      }
      const result=await store().runTransaction(async tx=>{`);
  host=once(host,'    });gate();return result;}};','    },options===undefined?undefined:{maxAttempts:1});gate();return result;}};');
  new vm.Script(source,{filename:VAULT});new vm.Script(host,{filename:ENTRY});
  const files={...prior.files,[VAULT]:source,[ENTRY]:host};delete files[prior.manifest.entry];
  return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({...prior.manifest,entry:ENTRY,
    state:'INACTIVE_CONDITIONAL_APPROVAL_CONSUMPTION_NOT_NATIVE_QUALIFIED',priorBundleSha256:PRIOR,
    consumption:Object.freeze({method:'Firestore.runTransaction',precondition:'EXACT_QUERY_VERSION_AND_ATOMIC_APPROVAL_VAULT_READS',exactNanoseconds:true,
      successWrites:1,additionalReads:2,maxAttempts:1,applicationRetry:false,releaseAfterAcknowledgedConsume:true,
      conflictOrLostReply:'WITHHOLD_URL_RETAIN_STATE_EXPLICIT_STATUS_ONLY',canonicalApplicationWrites:31,
      usesExistingTransactionCapture:true,nativeQualified:false}),
    files:Object.freeze(Object.keys(files).sort().map(path=>Object.freeze({path,bytes:Buffer.byteLength(files[path]),sha256:hash(files[path])}))),
    missingEvidence:Object.freeze([...prior.manifest.missingEvidence,
      'same-version plan: DOWNLOAD transaction groups become [2,1], direct consume hook unused; two additional transaction reads and one-attempt cap',
      'actual concurrent native calls, conflict/lost acknowledgement and exact audit/closure proof; current R09 is intake-only'])})});
}
