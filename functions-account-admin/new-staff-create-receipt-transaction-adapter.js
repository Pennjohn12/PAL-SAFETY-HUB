'use strict';

// Server-only, unwired persistence of a direct create acknowledgement. A
// lookup can never create, repair or substitute for this exact receipt.
const crypto=require('crypto');
const provenance=require('./new-staff-provenance-policy');
const VERSION='P9_NEW_STAFF_CREATE_RECEIPT_V1';
const HEX=/^[a-f0-9]{64}$/;
const STAFF_UID=/^staff_[a-f0-9]{48}$/;
const OP_KEYS=['schemaVersion','operationId','intentFingerprint','issuerUid','targetUid',
  'targetEmail','intendedRole','idempotencyKey','reservedAt','version','status','authCreatedAt',
  'receiptHash','invitationId','claimFingerprint','consumedReason'];
const AUDIT_KEYS=['schemaVersion','eventId','operationId','actorUid','transition','occurredAt',
  'version'];
const ACK_KEYS=['uid','email','createdAt','disabled'];
const STORED_KEYS=['schemaVersion','receiptId','operationId','targetUid','targetEmail',
  'authCreatedAt','source','fenceEventId','receiptHash','recordedAt'];
function deny(){const error=Error('New staff create receipt denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function hex(value){if(typeof value!=='string'||!HEX.test(value))deny();return value;}
function operation(value,operationId,{allowConfirmed=false}={}){exact(value,OP_KEYS);
  try{provenance.validateProvenanceRecord(value);}catch{deny();}
  if(value.operationId!==operationId
    ||!(value.status==='auth-create-fenced'&&value.version===2
      ||allowConfirmed&&value.status==='disabled-origin-confirmed'&&value.version===3)
    ||!STAFF_UID.test(value.targetUid))deny();
  return value;}
function audit(value,record){exact(value,AUDIT_KEYS);
  if(value.schemaVersion!==provenance.VERSION||value.eventId!==`${record.operationId}_2`
    ||value.operationId!==record.operationId||value.actorUid!==record.issuerUid
    ||value.transition!=='FENCE_CREATION'||value.version!==2
    ||!Number.isSafeInteger(value.occurredAt)||value.occurredAt<record.reservedAt
    ||value.occurredAt>record.reservedAt+300)deny();return value;}
function acknowledgement(value,record){exact(value,ACK_KEYS);
  if(value.uid!==record.targetUid||value.email!==record.targetEmail||value.disabled!==true
    ||!Number.isSafeInteger(value.createdAt)||value.createdAt<(record.reservedAt-30)*1000
    ||value.createdAt>(record.reservedAt+300)*1000)deny();return value;}
function hash(record,ack,fence){return crypto.createHash('sha256').update(JSON.stringify([
  VERSION,'receipt',record.operationId,ack.uid,ack.email,ack.createdAt,fence.eventId])).digest('hex');}
function stored(value,record,fence){exact(value,STORED_KEYS);
  if(value.schemaVersion!==VERSION||value.receiptId!==record.operationId
    ||value.operationId!==record.operationId||value.targetUid!==record.targetUid
    ||value.targetEmail!==record.targetEmail||value.source!=='acknowledged-createUser-result'
    ||value.fenceEventId!==fence.eventId||!Number.isSafeInteger(value.authCreatedAt)
    ||!Number.isSafeInteger(value.recordedAt)||value.recordedAt<fence.occurredAt
    ||value.recordedAt>record.reservedAt+300
    ||value.authCreatedAt<(record.reservedAt-30)*1000
    ||value.authCreatedAt>(record.reservedAt+300)*1000
    ||typeof value.receiptHash!=='string'||!HEX.test(value.receiptHash))deny();
  const expected=crypto.createHash('sha256').update(JSON.stringify([VERSION,'receipt',
    record.operationId,value.targetUid,value.targetEmail,value.authCreatedAt,fence.eventId]))
    .digest('hex');
  if(value.receiptHash!==expected||expected!==hash(record,{uid:value.targetUid,email:value.targetEmail,
    createdAt:value.authCreatedAt},fence))deny();
  if(record.status==='disabled-origin-confirmed'){
    const createReceipt=downstream(value);let canonicalHash;
    try{canonicalHash=provenance.computeCreateReceiptHash(createReceipt,record);}catch{deny();}
    if(record.authCreatedAt!==value.authCreatedAt||record.receiptHash!==canonicalHash)deny();}
  return value;}
function downstream(record){return Object.freeze({source:'acknowledged-createUser-result',
  operationId:record.operationId,uid:record.targetUid,email:record.targetEmail,
  authCreatedAt:record.authCreatedAt});}
function output(decision,value){return Object.freeze({decision,operationId:value.operationId,
  targetUid:value.targetUid,receiptHash:value.receiptHash,
  createReceipt:downstream(value)});}

function createNewStaffCreateReceiptTransactionAdapter({db,nowSeconds}={}){
  if(typeof db?.runTransaction!=='function'||typeof nowSeconds!=='function')
    throw new TypeError('Trusted create receipt dependencies required.');
  async function persistDirectAcknowledgement({operationId,providerAcknowledgement}={}){
    hex(operationId);let ack;try{ack=Object.freeze({...providerAcknowledgement});}catch{deny();}
    try{return await db.runTransaction(async tx=>{
      if(typeof tx?.get!=='function'||typeof tx?.create!=='function')deny();
      const record=operation(await tx.get(`staffSetupProvenance/${operationId}`),operationId);
      const fence=audit(await tx.get(`staffSetupAudit/${operationId}_2`),record);
      acknowledgement(ack,record);
      const path=`staffSetupCreateReceipts/${operationId}`;
      const existing=await tx.get(path);
      if(existing!==null&&existing!==undefined){const value=stored(existing,record,fence);
        if(value.authCreatedAt!==ack.createdAt)return deny();
        return output('OBSERVE_ONLY',value);}
      const now=nowSeconds();if(!Number.isSafeInteger(now)||now<fence.occurredAt
        ||now>record.reservedAt+300)deny();
      const value=Object.freeze({schemaVersion:VERSION,receiptId:operationId,
        operationId,targetUid:record.targetUid,targetEmail:record.targetEmail,
        authCreatedAt:ack.createdAt,source:'acknowledged-createUser-result',
        fenceEventId:fence.eventId,receiptHash:hash(record,ack,fence),recordedAt:now});
      stored(value,record,fence);tx.create(path,value);return output('PERSIST_CREATE_RECEIPT',value);
    });}catch{deny();}}
  async function readExact({operationId}={}){hex(operationId);
    try{return await db.runTransaction(async tx=>{
      const record=operation(await tx.get(`staffSetupProvenance/${operationId}`),operationId,
        {allowConfirmed:true});
      const fence=audit(await tx.get(`staffSetupAudit/${operationId}_2`),record);
      const value=await tx.get(`staffSetupCreateReceipts/${operationId}`);
      if(value===null||value===undefined)deny();return output('OBSERVE_ONLY',stored(value,record,fence));
    });}catch{deny();}}
  return Object.freeze({persistDirectAcknowledgement,readExact});
}
module.exports={VERSION,createNewStaffCreateReceiptTransactionAdapter};
