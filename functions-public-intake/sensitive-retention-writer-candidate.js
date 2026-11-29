'use strict';
// INACTIVE trusted-server transaction adapter. No endpoint, SDK, Storage,
// deletion dispatch, hold release, period change or implicit role authority.
const {createHash}=require('node:crypto');
const {normalizeObjectIdentity,validatePurpose,chainedAuditEvent}=require('./sensitive-vault-policy');
const {planVaultRetentionChange}=require('./sensitive-retention-coordination-candidate');
const deny=()=>{throw Error('P6_RETENTION_COORDINATION_DENIED');};
function literal(value,pattern){if(typeof value!=='string'||/[\r\n\0]/.test(value)||!pattern.test(value))return deny();return value;}
function version(value,Type){
  if(typeof Type!=='function'||!Type.prototype||!value||Object.getPrototypeOf(value)!==Type.prototype)return deny();
  const {seconds,nanoseconds}=value;
  if(!Number.isSafeInteger(seconds)||seconds< -62135596800||seconds>253402300799||!Number.isInteger(nanoseconds)||nanoseconds<0||nanoseconds>999999999)return deny();
  return [seconds,nanoseconds];
}
function createSensitiveRetentionWriter({db,TimestampType,authorizeInTransaction,readActivationMode,readProjectId,now}={}){
  if(!db||typeof db.doc!=='function'||typeof db.runTransaction!=='function'||typeof authorizeInTransaction!=='function'
    ||typeof readActivationMode!=='function'||typeof readProjectId!=='function'||typeof now!=='function')return deny();
  const gate=()=>{if(readActivationMode()!=='enabled'||readProjectId()!=='pal-safety-hub-staging'||db.projectId!=='pal-safety-hub-staging')return deny();};
  async function execute(input,serverActorUid,confirmationOnly){
    try{
      gate();
      const actorUid=literal(serverActorUid,/^[A-Za-z0-9_-]{1,128}$/),intakeId=literal(input?.intakeId,/^[A-Za-z0-9_-]{1,180}$/),
        operationId=literal(input?.operationId,/^p6-retention-[A-Za-z0-9_-]{8,100}$/),kind=input?.kind;
      if(!['add-hold','reserve'].includes(kind))return deny();
      const holdKind=kind==='add-hold'?literal(input.holdKind,/^(legalHold|hrHold)$/):null;
      const objectIdentity=normalizeObjectIdentity(input.objectIdentity),expectedVersion=Object.freeze(version(input.expectedVersion,TimestampType));
      if(!objectIdentity.path.startsWith('quarantine/newHireIntakes/'+intakeId+'/payrollIdUploads/'))return deny();
      const purpose=validatePurpose(input.purpose);
      // Copy all caller fields before awaiting. Client-requested time is never
      // retention authority; this trusted clock is evaluated inside each retry.
      const binding=Object.freeze({actorUid,intakeId,operationId,kind,holdKind,objectIdentity,expectedVersion,purpose});
      const requestHash=createHash('sha256').update(JSON.stringify(binding)).digest('hex');
      const eventId=createHash('sha256').update('p6-retention-coordination-v1\n'+operationId).digest('hex');
      const vaultRef=db.doc('sensitiveIntakeVaults/'+intakeId),eventRef=db.doc('sensitiveVaultAuditEvents/'+eventId),headRef=db.doc('sensitiveVaultAuditState/head');
      const result=await db.runTransaction(async tx=>{
        gate();
        // The injected trusted authorizer MUST read current policy/UID state
        // through tx.get on EVERY attempt, including receipt confirmation.
        // No Admin/Office/email default or caller-provided authorization exists.
        const authorization=await authorizeInTransaction(Object.freeze({get:ref=>tx.get(ref)}),Object.freeze({...binding}));gate();
        if(authorization?.allowed!==true||authorization.actorUid!==actorUid)return deny();
        const [vault,event,head]=await Promise.all([tx.get(vaultRef),tx.get(eventRef),tx.get(headRef)]);gate();
        if(!vault?.exists||typeof vault.data!=='function'||typeof event?.exists!=='boolean'||typeof head?.exists!=='boolean')return deny();
        const headData=head.exists?head.data():null;
        if(head.exists&&(!headData||headData.version!==1||typeof headData.eventHash!=='string'||!/^[a-f0-9]{64}$/.test(headData.eventHash)))return deny();
        // Reuse the existing approved audit schema; never emit an allowed
        // retention-delete event for a non-destructive coordination operation.
        const reason='coordination:'+kind+':'+(holdKind||'none')+':'+requestHash;
        const base={action:'manual-review',actorUid,actorEmail:'',intakeId,objectPath:objectIdentity.path,purpose,decision:'allowed',correlationId:operationId,reason};
        if(event.exists){
          if(!head.exists)return deny(); // An isolated receipt is not a coherent audit ledger.
          const stored=event.data(),expected=chainedAuditEvent(base,stored?.previousHash,stored?.occurredAt);
          if(JSON.stringify(Object.keys(stored).sort())!==JSON.stringify(Object.keys(expected).sort())
            ||Object.keys(expected).some(key=>stored[key]!==expected[key]))return deny();
          // Historical confirmation only: never asserts the current hold/state
          // still matches or credits a new reservation/deletion authorization.
          return {status:'previously-recorded',deletionAuthorized:false};
        }
        // Confirmation of an uncertain prior operation is STRICTLY read-only.
        // A missing receipt is uncertainty, never permission to resend a hold
        // or reservation, nor proof that a prior write did not occur.
        if(confirmationOnly)return deny();
        if(JSON.stringify(version(vault.updateTime,TimestampType))!==JSON.stringify(expectedVersion))return deny();
        const clock=now();if(!Number.isSafeInteger(clock)||clock<0||clock>253402300799000)return deny();
        const planned=planVaultRetentionChange({vault:vault.data(),objectIdentity,change:kind==='add-hold'
          ?{kind,holdKind}:{kind,operationId,now:clock},TimestampType});
        const occurredAt=new Date(clock).toISOString(),audit=chainedAuditEvent(base,headData?.eventHash||'',occurredAt);
        gate();
        // All reads finish first. The SDK transaction validates read versions;
        // the explicit update precondition additionally binds the reviewed one.
        tx.update(vaultRef,planned.patch,{lastUpdateTime:vault.updateTime});
        tx.create(eventRef,audit);
        tx.set(headRef,{version:1,eventId,eventHash:audit.eventHash,updatedAt:occurredAt});
        return {status:'recorded',deletionAuthorized:false};
      },{maxAttempts:3});
      gate(); // A committed but now disabled operation remains unconfirmed.
      if(!['recorded','previously-recorded'].includes(result?.status)||result.deletionAuthorized!==false)return deny();
      return result;
    }catch{throw Error('P6_RETENTION_COORDINATION_DENIED');}
  }
  return Object.freeze({change:(input,serverActorUid)=>execute(input,serverActorUid,false),
    confirm:(input,serverActorUid)=>execute(input,serverActorUid,true)});
}
module.exports={createSensitiveRetentionWriter};
