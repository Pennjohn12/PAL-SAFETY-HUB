// Inactive source composition, never writes/loads the frozen configured entry.
import {buildVaultAuthCandidate} from './package6-vault-auth-candidate.mjs';
const deny=()=>{throw Error('P6_UPLOAD_RECEIPT_SOURCE_DRIFT');};
function once(source,before,after){if(source.split(before).length!==2)return deny();return source.replace(before,()=>after);}
export function buildUploadReceiptCandidate(){
  const prior=buildVaultAuthCandidate();let source=prior.source;
  source=once(source,"const {createSensitiveVaultActorCandidate}=require('./sensitive-vault-actor-candidate');",
    "const {createSensitiveVaultActorCandidate}=require('./sensitive-vault-actor-candidate');\nconst {createUploadCompletionReceipt,replayUploadCompletionReceipt}=require('./public-upload-receipt-candidate');");
  const start=source.indexOf('exports.finalizePublicIntakeUploadV2 ='),end=source.indexOf('exports.getSensitiveIntakeVaultV1 =',start);
  if(start<0||end<=start)return deny();let body=source.slice(start,end);
  const before=`  if (grant.intakeId !== intakeId || grant.state !== 'issued' || grant.usedAt || grantExpires <= Date.now() || !safeEqualHex(text(grant.grantTokenHash, 64), hashToken(grantToken))) {
    throw new HttpsError('permission-denied', 'This PAL upload grant expired or was already used.');
  }`;
  const after=`  if (grant.intakeId !== intakeId || grantExpires <= Date.now() || !safeEqualHex(text(grant.grantTokenHash, 64), hashToken(grantToken))) {
    throw new HttpsError('permission-denied', 'This PAL upload grant is unavailable.');
  }
  const completionRequest={intakeId,authorizationId,expirationDate:text(request.data?.expirationDate,20),notes};
  const confirmCommittedUpload = async () => {
    const current = grant.folder === 'payrollIdUploads' ? await vaultRef(intakeId).get() : await intakeRef.get();
    const field = grant.folder === 'payrollIdUploads' ? 'payrollIdFiles' : 'certFiles';
    const freshGrantSnap=await authorizationRef.get(),freshGrant=freshGrantSnap.data() || {};
    if (!freshGrantSnap.exists || freshGrant.intakeId !== intakeId || (freshGrant.expiresAt?.toMillis?.() || 0) <= Date.now() || !safeEqualHex(text(freshGrant.grantTokenHash,64),hashToken(grantToken))) throw new HttpsError('permission-denied','This PAL upload grant is unavailable.');
    const result=replayUploadCompletionReceipt({request:completionRequest,grant:freshGrant,records:current.data()?.[field]});
    // Revalidate the intake capability after readback; no signing, scan queue,
    // mutation, replacement grant or backfill of ambiguous legacy state.
    const fresh = await intakeRef.get();requireActive(fresh.data() || {},token);
    // The final capability read can outlast the grant's remaining lifetime.
    if ((freshGrant.expiresAt?.toMillis?.() || 0) <= Date.now()) throw new HttpsError('permission-denied','This PAL upload grant is unavailable.');
    return result;
  };
  if (grant.state !== 'issued' || grant.usedAt) return confirmCommittedUpload();`;
  body=once(body,before,after);
  // Queue/copy work may outlast the capability or grant. Reuse the SAME
  // read-only protected-receipt/current-authority check before first success,
  // without undoing an already committed upload or automatically resending it.
  body=once(body,"  return { status: 'quarantined', scanQueueStatus, totalCount, record: { ...record, scanQueueState: scanQueueStatus } };",
    "  await confirmCommittedUpload();\n  return { status: 'quarantined', scanQueueStatus, totalCount, record: { ...record, scanQueueState: scanQueueStatus } };");
  // Verification failure is not authority to delete a possibly replaced/held
  // object. Preserve it and its evidence; no automatic Storage cleanup.
  body=once(body,"    await file.delete({ ignoreNotFound: true }).catch(() => {});",'    // Unverified object remains held; no deletion under this candidate.');
  body=once(body,'The uploaded file failed PAL security verification and was removed.','The uploaded file failed PAL security verification and remains locked for review.');
  // Revalidate expiry and immutable grant specification after Storage awaits,
  // inside the same transaction as the new private record and receipt.
  body=once(body,"    if (currentGrant.state !== 'issued' || currentGrant.usedAt || !safeEqualHex(text(currentGrant.grantTokenHash, 64), hashToken(grantToken)))",
    "    if (!snap.exists || !authSnap.exists || (currentGrant.expiresAt?.toMillis?.() || 0) <= Date.now() || ['intakeId','folder','path','name','label','size','contentType'].some(key=>currentGrant[key]!==grant[key]) || currentGrant.state !== 'issued' || currentGrant.usedAt || !safeEqualHex(text(currentGrant.grantTokenHash, 64), hashToken(grantToken)))");
  body=once(body,'  let totalCount = 0;','  let totalCount = 0;\n  let finalizationReceipt;');
  body=once(body,"    const files = Array.isArray(source[field]) ? source[field].filter(item => item?.path !== grant.path) : [];",
    "    if (source[field] !== undefined && !Array.isArray(source[field])) throw new HttpsError('failed-precondition','The protected upload remains unconfirmed.');\n    const files = Array.isArray(source[field]) ? source[field].slice() : [];\n    if (files.some(item => item?.path === grant.path)) throw new HttpsError('failed-precondition','An existing protected record requires reconciliation.');");
  body=once(body,'    files.push(record); totalCount = files.length;',
    '    files.push(record); totalCount = files.length;\n    finalizationReceipt=createUploadCompletionReceipt({request:completionRequest,record,totalCount});');
  body=once(body,"malwareScanStatus: 'pending', objectIdentity });","malwareScanStatus: 'pending', objectIdentity, finalizationReceipt });");
  source=source.slice(0,start)+body+source.slice(end);
  // A copied scan object is only evidence for the exact source snapshot. The
  // Storage awaits are outside Firestore's transaction; rebind before stamping
  // a queue result onto the current private record. Do not release or delete a
  // replaced/ambiguous record, or borrow ownership from a duplicate path.
  source=once(source,"    if (index < 0) throw new Error('missing-scan-record');",
    "    if (index < 0 || records.filter(item => item?.path === authorization.path).length !== 1) throw new Error('missing-or-ambiguous-scan-record');");
  source=once(source,"    mutate: ({ authorization: currentAuthorization, record: current, intake }) => {\n      if (expectedSyntheticTarget)",
    "    mutate: ({ authorization: currentAuthorization, record: current, intake }) => {\n      if (['intakeId','folder','path','name'].some(key => currentAuthorization[key] !== authorization[key])\n          || !sameObjectIdentity(currentAuthorization.objectIdentity, identity)\n          || !sameObjectIdentity(current.objectIdentity, identity)\n          || current.malwareScanStatus !== 'pending' || current.downloadable !== false\n          || current.securityStatus !== 'quarantined') throw new Error('scan-source-changed-before-queue-commit');\n      if (expectedSyntheticTarget)");
  return Object.freeze({...prior,source,state:'INACTIVE_COMBINED_VAULT_UPLOAD_SOURCE_NOT_RUNTIME_QUALIFIED'});
}
