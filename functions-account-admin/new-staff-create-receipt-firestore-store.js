'use strict';

// Structural Firestore seam only. One canonical fenced operation selects its
// version-2 audit and deterministic receipt slot. The only write is create-only.
const crypto=require('crypto');
const HEX=/^[a-f0-9]{64}$/;
const VERSION='P9_NEW_STAFF_CREATE_RECEIPT_V1';
const OP_KEYS=['schemaVersion','operationId','intentFingerprint','issuerUid','targetUid',
  'targetEmail','intendedRole','idempotencyKey','reservedAt','version','status','authCreatedAt',
  'receiptHash','invitationId','claimFingerprint','consumedReason'];
const AUDIT_KEYS=['schemaVersion','eventId','operationId','actorUid','transition','occurredAt',
  'version'];
const RECORD_KEYS=['schemaVersion','receiptId','operationId','targetUid','targetEmail',
  'authCreatedAt','source','fenceEventId','receiptHash','recordedAt'];
function deny(){const error=Error('New staff create receipt store denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function path(value){if(typeof value!=='string')deny();const parts=value.split('/');
  if(parts.length!==2)deny();
  if(!['staffSetupProvenance','staffSetupCreateReceipts'].includes(parts[0])
    &&parts[0]!=='staffSetupAudit')deny();
  if(parts[0]==='staffSetupAudit'){
    if(!/^[a-f0-9]{64}_2$/.test(parts[1]))deny();
  }else if(!HEX.test(parts[1]))deny();
  return {collection:parts[0],id:parts[1]};}
function operation(value,operationId){exact(value,OP_KEYS);
  if(value.schemaVersion!=='P9_NEW_STAFF_PROVENANCE_V1'||value.operationId!==operationId
    ||!(value.status==='auth-create-fenced'&&value.version===2
      ||value.status==='disabled-origin-confirmed'&&value.version===3)
    ||typeof value.targetUid!=='string'||typeof value.targetEmail!=='string'
    ||!Number.isSafeInteger(value.reservedAt)
    ||value.status==='auth-create-fenced'&&(value.authCreatedAt!==null||value.receiptHash!==null)
    ||value.status==='disabled-origin-confirmed'
      &&(!Number.isSafeInteger(value.authCreatedAt)||typeof value.receiptHash!=='string'))deny();
  return value;}
function audit(value,record){exact(value,AUDIT_KEYS);
  if(value.schemaVersion!==record.schemaVersion||value.eventId!==`${record.operationId}_2`
    ||value.operationId!==record.operationId||value.actorUid!==record.issuerUid
    ||value.transition!=='FENCE_CREATION'||value.version!==2
    ||!Number.isSafeInteger(value.occurredAt)||value.occurredAt<record.reservedAt
    ||value.occurredAt>record.reservedAt+300)deny();return value;}
function receipt(value,record,fence){exact(value,RECORD_KEYS);
  if(value.schemaVersion!==VERSION
    ||value.operationId!==record.operationId||value.receiptId!==record.operationId
    ||value.targetUid!==record.targetUid||value.targetEmail!==record.targetEmail
    ||!Number.isSafeInteger(value.authCreatedAt)||!Number.isSafeInteger(value.recordedAt)
    ||value.source!=='acknowledged-createUser-result'
    ||typeof value.receiptHash!=='string'||!HEX.test(value.receiptHash)
    ||value.fenceEventId!==fence.eventId||value.recordedAt<fence.occurredAt
    ||value.recordedAt>record.reservedAt+300
    ||value.authCreatedAt<(record.reservedAt-30)*1000
    ||value.authCreatedAt>(record.reservedAt+300)*1000)deny();
  const expected=crypto.createHash('sha256').update(JSON.stringify([VERSION,'receipt',
    record.operationId,value.targetUid,value.targetEmail,value.authCreatedAt,fence.eventId]))
    .digest('hex');if(value.receiptHash!==expected)deny();}

function createNewStaffCreateReceiptFirestoreStore({firestore}={}){
  if(typeof firestore?.runTransaction!=='function'||typeof firestore?.collection!=='function')
    throw new TypeError('Trusted Firestore dependency required.');
  const ref=value=>{const parsed=path(value),result=firestore.collection(parsed.collection)?.doc?.(
      parsed.id);if(!result||result.path!==value)deny();return result;};
  async function runTransaction(callback){if(typeof callback!=='function')deny();
    try{return await firestore.runTransaction(async nativeTx=>{
      if(typeof nativeTx?.get!=='function'||typeof nativeTx?.create!=='function')deny();
      let operationId=null,operationRead=false,auditRead=false,receiptRead=false;
      let operationValue=null,auditValue=null;
      let stored=null,wrote=false,poisoned=false;const requested=new Set();
      const reject=()=>{poisoned=true;deny();};
      const tx=Object.freeze({get:async value=>{
        if(poisoned||wrote||requested.has(value))reject();let parsed;
        try{parsed=path(value);}catch{reject();}
        if(operationId===null){if(parsed.collection!=='staffSetupProvenance')reject();
          operationId=parsed.id;
        }else if(parsed.collection==='staffSetupAudit'&&parsed.id===`${operationId}_2`){/* exact */
        }else if(parsed.collection==='staffSetupCreateReceipts'&&parsed.id===operationId
          &&auditRead){/* exact */
        }else reject();
        requested.add(value);const snap=await nativeTx.get(ref(value));
        if(typeof snap?.exists!=='boolean')reject();const data=snap.exists?snap.data():null;
        if(parsed.collection==='staffSetupProvenance'){if(data===null)reject();
          operationValue=operation(data,operationId);operationRead=true;}
        else if(parsed.collection==='staffSetupAudit'){if(data===null)reject();
          auditValue=audit(data,operationValue);auditRead=true;}
        else {if(data!==null)receipt(data,operationValue,auditValue);
          stored=data;receiptRead=true;}
        return data;},
      create:(value,data)=>{if(poisoned||wrote||!operationRead||!auditRead||!receiptRead
          ||stored!==null||operationValue.status!=='auth-create-fenced'
          ||value!==`staffSetupCreateReceipts/${operationId}`)reject();
        receipt(data,operationValue,auditValue);nativeTx.create(ref(value),data);wrote=true;}});
      const result=await callback(tx);
      if(poisoned||!operationId||!operationRead||!auditRead||!receiptRead
        ||!wrote&&stored===null)deny();return result;
    });}catch{deny();}}
  return Object.freeze({runTransaction});
}
module.exports={createNewStaffCreateReceiptFirestoreStore};
