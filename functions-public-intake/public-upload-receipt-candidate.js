'use strict';
const {createHash}=require('node:crypto');
const {normalizeObjectIdentity,sameObjectIdentity}=require('./sensitive-vault-policy');
const deny=()=>{throw Object.assign(Error('The protected upload remains unconfirmed.'),{code:'failed-precondition'});};
function scalar(value,max){if(typeof value!=='string'||value.length>max||/[\0\r\n]/.test(value))return deny();return value;}
function completionHash(input){
  const intakeId=scalar(input?.intakeId,180),authorizationId=scalar(input?.authorizationId,180);
  const expirationDate=scalar(input?.expirationDate,20),notes=input?.notes;
  if(!/^[A-Za-z0-9_-]{1,180}$/.test(intakeId)||!/^[A-Za-z0-9_-]{8,180}$/.test(authorizationId)||typeof notes!=='string'||notes.length>1200||notes.includes('\0'))return deny();
  return createHash('sha256').update(JSON.stringify({version:1,intakeId,authorizationId,expirationDate,notes})).digest('hex');
}
function boundPath(request,identity){
  const prefix='quarantine/newHireIntakes/'+request.intakeId+'/';
  if(!identity.path.startsWith(prefix))return deny();
  const tail=identity.path.slice(prefix.length),folder=tail.split('/')[0];
  const extension=identity.path.split('.').at(-1);
  const types={pdf:'application/pdf',jpg:'image/jpeg',jpeg:'image/jpeg',png:'image/png',webp:'image/webp',heic:'image/heic',heif:'image/heif'};
  if(!['certUploads','payrollIdUploads'].includes(folder)||types[extension]!==identity.contentType
    ||tail!==folder+'/'+request.authorizationId+'.'+extension)return deny();
  return folder;
}
// INACTIVE. Called INSIDE the first finalizer transaction, stored atomically with
// its protected record and consumed grant. Never supplied by a browser receipt.
function createUploadCompletionReceipt({request,record,totalCount}){
  const requestHash=completionHash(request),identity=normalizeObjectIdentity(record?.objectIdentity);
  boundPath(request,identity);
  if(record?.path!==identity.path||record.securityStatus!=='quarantined'||record.malwareScanStatus!=='pending'||record.downloadable!==false
    ||!Number.isSafeInteger(totalCount)||totalCount<1||totalCount>12)return deny();
  return {version:1,requestHash,objectIdentity:{...identity},totalCount,
    record:{path:identity.path,securityStatus:'quarantined',malwareScanStatus:'pending',downloadable:false}};
}
// Caller MUST first validate the same active intake capability, separate grant
// secret and unexpired grant. This only confirms its historical commit, NEVER
// current clean state, permission to release, availability or current file count.
function replayUploadCompletionReceipt({request,grant,records}){
  if(!grant?.usedAt||!['quarantined','scan-queued','scan-result-recording','scan-clean','scan-manual-review','scan-queue-failed'].includes(grant.state))return deny();
  const receipt=grant.finalizationReceipt;
  if(!receipt||receipt.version!==1||receipt.requestHash!==completionHash(request)||!sameObjectIdentity(receipt.objectIdentity,grant.objectIdentity)
    ||!Number.isSafeInteger(receipt.totalCount)||receipt.totalCount<1||receipt.totalCount>12||receipt.record?.path!==grant.path
    ||receipt.record?.securityStatus!=='quarantined'||receipt.record?.malwareScanStatus!=='pending'||receipt.record?.downloadable!==false)return deny();
  const identity=normalizeObjectIdentity(receipt.objectIdentity);
  if(boundPath(request,identity)!==grant.folder||identity.path!==grant.path||!Array.isArray(records))return deny();
  const matching=records.filter(record=>record?.path===grant.path);
  if(matching.length!==1||!sameObjectIdentity(matching[0].objectIdentity,identity))return deny();
  return {status:'quarantined',scanQueueStatus:'check-current-status',replayed:true,totalCount:receipt.totalCount,record:{...receipt.record}};
}
module.exports={createUploadCompletionReceipt,replayUploadCompletionReceipt};
