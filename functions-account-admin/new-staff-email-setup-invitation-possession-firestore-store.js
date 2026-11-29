'use strict';

// Structural Firestore binding only. It permits the exact possession read
// closure and either an existing complete pair or one create-only record/audit pair.
const possessionPolicy=require('./new-staff-email-setup-invitation-possession-policy');
const HEX=/^[a-f0-9]{64}$/;
const UID=/^[A-Za-z0-9:_-]{1,128}$/;
const ORIGIN_KEYS=['schemaVersion','operationId','intentFingerprint','issuerUid','targetUid',
  'targetEmail','intendedRole','idempotencyKey','reservedAt','version','status',
  'authCreatedAt','receiptHash','invitationId','claimFingerprint','consumedReason'];
const CLAIM_KEYS=['schemaVersion','operationId','setupId','createdAt'];
const SETUP_KEYS=['schemaVersion','setupId','operationId','targetUid','targetEmail',
  'targetAuthCreatedAt','invitationHash','issuerUid','createdAt','expiresAt','version','status',
  'activationAttemptId','activationStartedAt','enableOutcome'];
const RECORD_KEYS=['schemaVersion','possessionId','setupId','operationId','targetUid',
  'invitationHash','consumedAt','version','status'];
const EVENT_KEYS=['schemaVersion','eventId','possessionId','setupId','operationId','actorKind',
  'transition','occurredAt','version'];
function deny(){const error=Error('New staff invitation possession Firestore store denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function parse(path){if(typeof path!=='string')deny();const parts=path.split('/');
  if(parts.length!==2)deny();const [collection,id]=parts;
  if(['staffSetupProvenance','staffSetupEmailSetupClaims','staffSetupEmailSetups',
    'staffSetupEmailSetupPossessions'].includes(collection)){if(!HEX.test(id))deny();}
  else if(collection==='staffSetupAudit'){if(!/^[a-f0-9]{64}_3$/.test(id))deny();}
  else if(collection==='staffSetupEmailSetupAudit'){
    if(!/^[a-f0-9]{64}_[12]$/.test(id))deny();}
  else if(collection==='staffSetupEmailSetupPossessionAudit'){
    if(!/^[a-f0-9]{64}_1$/.test(id))deny();}
  else if(collection==='users'){if(!UID.test(id))deny();}
  else deny();return {collection,id};}
function bindOrigin(value,operationId){exact(value,ORIGIN_KEYS);
  if(value.operationId!==operationId||value.version!==3
    ||value.status!=='disabled-origin-confirmed'||!UID.test(value.targetUid)
    ||!UID.test(value.issuerUid)||typeof value.targetEmail!=='string')deny();
  return Object.freeze({operationId,targetUid:value.targetUid,issuerUid:value.issuerUid,
    targetEmail:value.targetEmail,targetAuthCreatedAt:value.authCreatedAt});}
function bindClaim(value,binding){exact(value,CLAIM_KEYS);
  if(value.schemaVersion!=='P9_EMAIL_SETUP_ORIGIN_CLAIM_V1'
    ||value.operationId!==binding.operationId||!HEX.test(value.setupId)
    ||!Number.isSafeInteger(value.createdAt))deny();return value.setupId;}
function bindSetup(value,binding,setupId){exact(value,SETUP_KEYS);
  if(value.setupId!==setupId||value.operationId!==binding.operationId
    ||value.targetUid!==binding.targetUid||value.targetEmail!==binding.targetEmail
    ||value.targetAuthCreatedAt!==binding.targetAuthCreatedAt
    ||value.issuerUid!==binding.issuerUid||value.version!==1
    ||value.status!=='invitation-reserved'||!HEX.test(value.invitationHash))deny();
  return Object.freeze({invitationHash:value.invitationHash});}
function record(value,binding,setupId,possessionId,setup){exact(value,RECORD_KEYS);
  if(value.schemaVersion!==possessionPolicy.VERSION||value.possessionId!==possessionId
    ||value.setupId!==setupId||value.operationId!==binding.operationId
    ||value.targetUid!==binding.targetUid||value.invitationHash!==setup.invitationHash
    ||!Number.isSafeInteger(value.consumedAt)||value.version!==1
    ||value.status!=='invitation-possession-confirmed')deny();}
function audit(value,binding,setupId,possessionId,recordValue){exact(value,EVENT_KEYS);
  if(value.schemaVersion!==possessionPolicy.VERSION||value.eventId!==`${possessionId}_1`
    ||value.possessionId!==possessionId||value.setupId!==setupId
    ||value.operationId!==binding.operationId||value.actorKind!=='bearer-invitation'
    ||value.transition!=='CONFIRM_INVITATION_POSSESSION'
    ||value.occurredAt!==recordValue.consumedAt||value.version!==1)deny();}

function createNewStaffEmailSetupInvitationPossessionFirestoreStore({firestore}={}){
  if(typeof firestore?.runTransaction!=='function'||typeof firestore?.collection!=='function')
    throw new TypeError('Trusted Firestore dependency required.');
  const ref=path=>{const parsed=parse(path),value=firestore.collection(parsed.collection)?.doc?.(
      parsed.id);if(!value||value.path!==path)deny();return value;};
  async function get(path){try{const parsed=parse(path);
      if(parsed.collection!=='staffSetupProvenance')deny();const snapshot=await ref(path).get();
      if(typeof snapshot?.exists!=='boolean')deny();return snapshot.exists?snapshot.data():null;
    }catch{deny();}}
  async function runTransaction(callback){if(typeof callback!=='function')deny();
    try{return await firestore.runTransaction(async nativeTx=>{
      if(typeof nativeTx?.get!=='function'||typeof nativeTx?.create!=='function')deny();
      let step=0,binding=null,setupId=null,setupBinding=null,possessionId=null;
      let existing=null,existingAudit=null,writeStep=0,poisoned=false;
      const requested=new Set(),completed=new Set();
      const reject=()=>{poisoned=true;deny();};
      const expected=()=>{
        if(step===0)return null;
        if(step===1)return `staffSetupAudit/${binding.operationId}_3`;
        if(step===2)return `users/${binding.targetUid}`;
        if(step===3)return `staffSetupEmailSetupClaims/${binding.operationId}`;
        if(step===4)return `staffSetupEmailSetups/${setupId}`;
        if(step===5)return `staffSetupEmailSetupAudit/${setupId}_1`;
        if(step===6)return `staffSetupEmailSetupAudit/${setupId}_2`;
        if(step===7)return `staffSetupEmailSetupPossessions/${possessionId}`;
        if(step===8)return `staffSetupEmailSetupPossessionAudit/${possessionId}_1`;
        return undefined;};
      const tx=Object.freeze({
        get:async path=>{if(poisoned||writeStep!==0||requested.has(path))reject();
          let parsed;try{parsed=parse(path);}catch{reject();}
          if(step===0){if(parsed.collection!=='staffSetupProvenance')reject();}
          else if(path!==expected())reject();requested.add(path);
          let snapshot;try{snapshot=await nativeTx.get(ref(path));}catch{reject();}
          if(typeof snapshot?.exists!=='boolean')reject();
          const value=snapshot.exists?snapshot.data():null;
          if(step===0){if(value===null)reject();binding=bindOrigin(value,parsed.id);}
          else if(step===3){if(value===null)reject();setupId=bindClaim(value,binding);
            possessionId=possessionPolicy.possessionIdFor(setupId);}
          else if(step===4){if(value===null)reject();setupBinding=bindSetup(value,binding,setupId);}
          else if(step===7){if(value!==null)record(value,binding,setupId,possessionId,setupBinding);
            existing=value;}
          else if(step===8){if(value!==null){if(existing===null)reject();
              audit(value,binding,setupId,possessionId,existing);}existingAudit=value;}
          completed.add(path);step++;return value;},
        create:(path,value)=>{if(poisoned||step!==9||requested.size!==9)reject();
          if(writeStep===0&&(existing!==null||existingAudit!==null))reject();
          if(writeStep===0){if(path!==`staffSetupEmailSetupPossessions/${possessionId}`)reject();
            record(value,binding,setupId,possessionId,setupBinding);
            nativeTx.create(ref(path),value);existing=value;writeStep=1;return;}
          if(writeStep===1){if(path!==`staffSetupEmailSetupPossessionAudit/${possessionId}_1`)
              reject();audit(value,binding,setupId,possessionId,existing);
            nativeTx.create(ref(path),value);existingAudit=value;writeStep=2;return;}reject();}
      });
      const result=await callback(tx);
      if(poisoned||step!==9||existing===null!== (existingAudit===null)
        ||writeStep!==0&&writeStep!==2||writeStep===0&&existing===null)deny();
      return result;
    });}catch{deny();}}
  return Object.freeze({get,runTransaction});
}

module.exports={createNewStaffEmailSetupInvitationPossessionFirestoreStore};
