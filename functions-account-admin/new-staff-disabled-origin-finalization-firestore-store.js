'use strict';

// Structural Firestore binding only. It supplies no transition authority and
// is not imported by any endpoint. Callback-local state is recreated on every
// native transaction attempt.
const HEX=/^[a-f0-9]{64}$/;
const UID=/^staff_[a-f0-9]{48}$/;
const RECORD_KEYS=['schemaVersion','operationId','intentFingerprint','issuerUid','targetUid',
  'targetEmail','intendedRole','idempotencyKey','reservedAt','version','status',
  'authCreatedAt','receiptHash','invitationId','claimFingerprint','consumedReason'];
const EVENT_KEYS=['schemaVersion','eventId','operationId','actorUid','transition',
  'occurredAt','version'];
const PROFILE_KEYS=['schemaVersion','uid','email','role','accessLevel','accountState','disabled',
  'registrationProvenance','staffSetupOperationId','authCreatedAt','createdAt'];
function deny(){const error=new Error('New staff disabled-origin Firestore store denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function parse(path){
  if(typeof path!=='string')deny();const parts=path.split('/');if(parts.length!==2)deny();
  const [collection,id]=parts;
  if(collection==='staffSetupProvenance'){if(!HEX.test(id))deny();}
  else if(collection==='staffSetupConfig'){if(id!=='emailClaimHmacV1')deny();}
  else if(collection==='staffSetupEmailClaims'){if(!/^hmacv1_[a-f0-9]{64}$/.test(id))deny();}
  else if(collection==='staffSetupUidClaims'||collection==='users'){if(!UID.test(id))deny();}
  else if(collection==='staffSetupAudit'){if(!/^[a-f0-9]{64}_[123]$/.test(id))deny();}
  else deny();return {collection,id};
}
function bindRecord(value,operationId){
  exact(value,RECORD_KEYS);
  if(value.operationId!==operationId||!HEX.test(value.intentFingerprint)
    ||!UID.test(value.targetUid)||typeof value.targetEmail!=='string'
    ||typeof value.issuerUid!=='string')deny();
  return Object.freeze({operationId,intentFingerprint:value.intentFingerprint,
    issuerUid:value.issuerUid,targetUid:value.targetUid,targetEmail:value.targetEmail,
    reservedAt:value.reservedAt,idempotencyKey:value.idempotencyKey,
    intendedRole:value.intendedRole});
}
function sameBinding(value,binding){
  exact(value,RECORD_KEYS);
  for(const key of ['operationId','intentFingerprint','issuerUid','targetUid','targetEmail',
    'reservedAt','idempotencyKey','intendedRole'])if(value[key]!==binding[key])deny();
}

function createNewStaffDisabledOriginFinalizationFirestoreStore({firestore}={}){
  if(typeof firestore?.runTransaction!=='function'||typeof firestore?.collection!=='function')
    throw new TypeError('Trusted Firestore dependency required.');
  const ref=path=>{const {collection,id}=parse(path);
    const value=firestore.collection(collection)?.doc?.(id);
    if(!value||value.path!==path)deny();return value;};

  async function runTransaction(callback){
    if(typeof callback!=='function')deny();
    try{return await firestore.runTransaction(async nativeTx=>{
      if(typeof nativeTx?.get!=='function'||typeof nativeTx?.update!=='function'
        ||typeof nativeTx?.create!=='function')deny();
      let binding=null,initialPath=null,emailPath=null,writeStep=0,poisoned=false;
      let audit3Absent=false,profileAbsent=false;
      const requested=new Set(),completed=new Set();
      const reject=()=>{poisoned=true;deny();};
      const required=()=>[
        `staffSetupProvenance/${binding.operationId}`,'staffSetupConfig/emailClaimHmacV1',
        emailPath,`staffSetupUidClaims/${binding.targetUid}`,
        `staffSetupAudit/${binding.operationId}_1`,`staffSetupAudit/${binding.operationId}_2`,
        `staffSetupAudit/${binding.operationId}_3`,`users/${binding.targetUid}`];
      const tx=Object.freeze({
        get:async path=>{
          if(poisoned||writeStep!==0||requested.has(path))reject();
          let parsed;try{parsed=parse(path);}catch{reject();}
          const {collection,id}=parsed;
          if(binding===null){
            if(collection!=='staffSetupProvenance'||initialPath!==null)reject();
            initialPath=path;
          }
          if(binding!==null){
            const allowed=collection==='staffSetupProvenance'&&id===binding.operationId
              ||collection==='staffSetupConfig'&&id==='emailClaimHmacV1'
              ||collection==='staffSetupEmailClaims'
              ||collection==='staffSetupUidClaims'&&id===binding.targetUid
              ||collection==='staffSetupAudit'&&[
                `${binding.operationId}_1`,`${binding.operationId}_2`,
                `${binding.operationId}_3`].includes(id)
              ||collection==='users'&&id===binding.targetUid;
            if(!allowed||collection==='staffSetupEmailClaims'&&emailPath!==null)reject();
            if(collection==='staffSetupEmailClaims')emailPath=path;
          }
          requested.add(path);
          try{
            const snapshot=await nativeTx.get(ref(path));
            if(typeof snapshot?.exists!=='boolean')reject();
            const value=snapshot.exists?snapshot.data():null;
            if(binding===null){if(value===null)reject();binding=bindRecord(value,id);}
            if(collection==='staffSetupAudit'&&id===`${binding.operationId}_3`)
              audit3Absent=value===null;
            if(collection==='users'&&id===binding.targetUid)profileAbsent=value===null;
            completed.add(path);return value;
          }catch{reject();}
        },
        update:(path,value)=>{
          if(poisoned||writeStep!==0||!binding
            ||required().some(item=>!item||!completed.has(item))
            ||path!==`staffSetupProvenance/${binding.operationId}`)reject();
          sameBinding(value,binding);
          if(value.status!=='disabled-origin-confirmed'||value.version!==3
            ||!Number.isSafeInteger(value.authCreatedAt)||!HEX.test(value.receiptHash)
            ||value.invitationId!==null||value.claimFingerprint!==null
            ||value.consumedReason!==null)reject();
          nativeTx.update(ref(path),value);writeStep=1;
        },
        create:(path,value)=>{
          if(poisoned||!binding)reject();
          if(writeStep===1){
            if(!audit3Absent||path!==`staffSetupAudit/${binding.operationId}_3`)reject();
            exact(value,EVENT_KEYS);
            if(value.eventId!==`${binding.operationId}_3`
              ||value.operationId!==binding.operationId||value.actorUid!==binding.issuerUid
              ||value.transition!=='CONFIRM_DISABLED_ORIGIN'||value.version!==3)reject();
            nativeTx.create(ref(path),value);writeStep=2;return;
          }
          if(writeStep===2){
            if(!profileAbsent||path!==`users/${binding.targetUid}`)reject();
            exact(value,PROFILE_KEYS);
            if(value.schemaVersion!=='P9_DISABLED_ORIGIN_PROFILE_V1'
              ||value.uid!==binding.targetUid||value.email!==binding.targetEmail
              ||value.role!=='employee'||value.accessLevel!=='employee'
              ||value.accountState!=='new-staff-setup-pending'||value.disabled!==true
              ||value.registrationProvenance!=='admin-controlled-disabled-v1'
              ||value.staffSetupOperationId!==binding.operationId
              ||!Number.isSafeInteger(value.authCreatedAt)
              ||!Number.isSafeInteger(value.createdAt))reject();
            nativeTx.create(ref(path),value);writeStep=3;return;
          }
          reject();
        }
      });
      const result=await callback(tx);
      if(poisoned||writeStep!==0&&writeStep!==3)deny();
      return result;
    });}catch{deny();}
  }
  return Object.freeze({runTransaction});
}

module.exports={createNewStaffDisabledOriginFinalizationFirestoreStore};
