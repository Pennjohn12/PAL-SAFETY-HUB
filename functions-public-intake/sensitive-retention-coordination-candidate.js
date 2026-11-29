'use strict';
// INACTIVE transaction-planning primitives only. Caller must atomically read and
// replace the SAME private record, with reviewed current server authorization.
// No SDK, persistence, timers, deletion token, dispatch, hold release or grants.
const {createHash}=require('node:crypto');
const {normalizeObjectIdentity,sameObjectIdentity,retentionDecision}=require('./sensitive-vault-policy');
const deny=()=>{throw Object.assign(Error('Retention coordination requires review.'),{code:'failed-precondition'});};
function timestampParts(value,TimestampType){
  if(TimestampType===undefined)return null;
  if(typeof TimestampType!=='function'||!TimestampType.prototype)return deny();
  if(!value||Object.getPrototypeOf(value)!==TimestampType.prototype)return null;
  const seconds=value.seconds,nanoseconds=value.nanoseconds;
  if(!Number.isSafeInteger(seconds)||seconds< -62135596800||seconds>253402300799
    ||!Number.isInteger(nanoseconds)||nanoseconds<0||nanoseconds>999999999)return deny();
  return {seconds,nanoseconds};
}
function canonical(value,TimestampType){
  const timestamp=timestampParts(value,TimestampType);
  if(timestamp)return '@p6-timestamp('+timestamp.seconds+','+timestamp.nanoseconds+')';
  if(value===null||['boolean','string'].includes(typeof value))return JSON.stringify(value);
  if(typeof value==='number'&&Number.isFinite(value))return JSON.stringify(value);
  if(Array.isArray(value))return '['+value.map(item=>canonical(item,TimestampType)).join(',')+']';
  if(value&&[Object.prototype,null].includes(Object.getPrototypeOf(value)))return '{'+Object.keys(value).sort().map(k=>JSON.stringify(k)+':'+canonical(value[k],TimestampType)).join(',')+'}';
  // Only the explicit trusted SDK Timestamp type is recognized. No Date,
  // toMillis/JSON duck-typing, FieldValue sentinel or lost-nanosecond coercion.
  return deny();
}
function copyData(value,TimestampType){
  if(timestampParts(value,TimestampType))return value;
  if(Array.isArray(value))return value.map(item=>copyData(item,TimestampType));
  if(value&&[Object.prototype,null].includes(Object.getPrototypeOf(value)))return Object.fromEntries(Object.keys(value).map(key=>[key,copyData(value[key],TimestampType)]));
  return value; // binding's canonical pass has already rejected other types
}
function binding(record,TimestampType){
  if(!record||![Object.prototype,null].includes(Object.getPrototypeOf(record)))return deny();
  const identity=normalizeObjectIdentity(record.objectIdentity);
  // The current non-deleted schema has no retentionState field. Never turn an
  // unknown/in-flight/tombstoned state into a successful hold or reservation.
  // Supporting any future state needs its explicit reconciliation contract.
  if(record.path!==identity.path||record.retentionState!==undefined)return deny();
  for(const flag of ['legalHold','hrHold'])if(record[flag]!==undefined&&typeof record[flag]!=='boolean')return deny();
  const {retentionCoordination,...content}=record;
  const digest=createHash('sha256').update(canonical(content,TimestampType)).digest('hex');
  return {identity,digest};
}
function coordination(record){
  const value=record.retentionCoordination;
  if(value===undefined)return {version:1,revision:0,phase:'idle'};
  if(!value||value.version!==1||!Number.isSafeInteger(value.revision)||value.revision<1||value.revision>=Number.MAX_SAFE_INTEGER
    ||!['reserved','cancelled-by-hold'].includes(value.phase))return deny();
  const keys=value.phase==='reserved'?['version','revision','phase','operationId','contentHash','objectIdentity']:['version','revision','phase'];
  if(Object.keys(value).length!==keys.length||keys.some(key=>!Object.hasOwn(value,key)))return deny();
  if(value.phase==='reserved'){
    operation(value.operationId);normalizeObjectIdentity(value.objectIdentity);
    if(typeof value.contentHash!=='string'||!/^[a-f0-9]{64}$/.test(value.contentHash))return deny();
  }
  return value;
}
function operation(value){if(typeof value!=='string'||/[\r\n\0]/.test(value)||!/^p6-retention-[A-Za-z0-9_-]{8,100}$/.test(value))return deny();return value;}
function nextRevision(current){if(current.revision>=Number.MAX_SAFE_INTEGER-1)return deny();return current.revision+1;}
function planRetentionReservation({record,operationId,now,TimestampType}){
  if(typeof now!=='number'||!Number.isFinite(now))return deny();
  operation(operationId);const {identity,digest}=binding(record,TimestampType),current=coordination(record);
  if(retentionDecision(record,now).action!=='delete-object')return deny();
  if(current.phase==='reserved'){
    if(current.operationId!==operationId||current.contentHash!==digest||!sameObjectIdentity(current.objectIdentity,identity))return deny();
    return {record:copyData(record,TimestampType),replayed:true,deletionAuthorized:false};
  }
  return {record:{...copyData(record,TimestampType),retentionCoordination:{version:1,revision:nextRevision(current),
    phase:'reserved',operationId,contentHash:digest,objectIdentity:{...identity}}},replayed:false,deletionAuthorized:false};
}
function planRetentionHold({record,kind,TimestampType}){
  if(!['legalHold','hrHold'].includes(kind))return deny();
  binding(record,TimestampType);const current=coordination(record);
  // Unknown/in-flight/deleted state is not silently converted to a successful
  // hold. Cross-service irreversible deletion still needs reconciliation.
  return {record:{...copyData(record,TimestampType),[kind]:true,retentionCoordination:{version:1,revision:nextRevision(current),
    phase:'cancelled-by-hold'}},deletionAuthorized:false};
}
function inspectRetentionReservation({record,operationId,now,TimestampType}){
  try{if(typeof now!=='number'||!Number.isFinite(now))return deny();const {identity,digest}=binding(record,TimestampType),current=coordination(record);
    return {matches:current.phase==='reserved'&&current.operationId===operation(operationId)&&current.contentHash===digest
      &&sameObjectIdentity(current.objectIdentity,identity)&&retentionDecision(record,now).action==='delete-object',deletionAuthorized:false};
  }catch{return {matches:false,deletionAuthorized:false};}
}
// Exact existing vault schema projection for a future SAME-document transaction.
// This is not a writer/endpoint: caller must read the current native snapshot,
// authorize independently, stage its audit and commit this patch atomically.
function planVaultRetentionChange({vault,objectIdentity,change,TimestampType}){
  const identity=normalizeObjectIdentity(objectIdentity);
  if(!vault||!Array.isArray(vault.payrollIdFiles)||!change||!['reserve','add-hold'].includes(change.kind))return deny();
  const matching=vault.payrollIdFiles.map((record,index)=>({record,index})).filter(({record})=>record?.path===identity.path);
  if(matching.length!==1||!sameObjectIdentity(matching[0].record.objectIdentity,identity))return deny();
  const {record,index}=matching[0];
  const planned=change.kind==='reserve'?planRetentionReservation({record,operationId:change.operationId,now:change.now,TimestampType}):planRetentionHold({record,kind:change.holdKind,TimestampType});
  // Return only the field the trusted transaction may patch. No private vault
  // notes/metadata are exposed as an endpoint response or silently replaced.
  // Do not structuredClone unrelated native SDK values: it can erase a
  // Timestamp's prototype and turn preserved data into a different field type.
  return {patch:{payrollIdFiles:vault.payrollIdFiles.map((item,i)=>i===index?planned.record:item)},deletionAuthorized:false};
}
module.exports={planRetentionReservation,planRetentionHold,inspectRetentionReservation,planVaultRetentionChange};
