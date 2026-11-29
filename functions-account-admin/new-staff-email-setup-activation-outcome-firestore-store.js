'use strict';

const crypto=require('crypto');
const HEX=/^[a-f0-9]{64}$/;
const UID=/^[A-Za-z0-9:_-]{1,128}$/;
const STAFF_UID=/^staff_[a-f0-9]{48}$/;
const SETUP_VERSION='P9_EMAIL_SETUP_ACTIVATION_V1';
const OUTCOME_VERSION='P9_EMAIL_SETUP_ACTIVATION_OUTCOME_V1';
const ORIGIN_KEYS=['schemaVersion','operationId','intentFingerprint','issuerUid','targetUid',
  'targetEmail','intendedRole','idempotencyKey','reservedAt','version','status',
  'authCreatedAt','receiptHash','invitationId','claimFingerprint','consumedReason'];
const ORIGIN_AUDIT_KEYS=['schemaVersion','eventId','operationId','actorUid','transition',
  'occurredAt','version'];
const PROFILE_KEYS=['schemaVersion','uid','email','role','accessLevel','accountState','disabled',
  'registrationProvenance','staffSetupOperationId','authCreatedAt','createdAt'];
const CLAIM_KEYS=['schemaVersion','operationId','setupId','createdAt'];
const SETUP_KEYS=['schemaVersion','setupId','operationId','targetUid','targetEmail',
  'targetAuthCreatedAt','invitationHash','issuerUid','createdAt','expiresAt','version','status',
  'activationAttemptId','activationStartedAt','enableOutcome'];
const SETUP_AUDIT_KEYS=['schemaVersion','eventId','setupId','operationId','actorUid',
  'transition','occurredAt','version'];
const OUTCOME_KEYS=['schemaVersion','outcomeId','setupId','operationId','targetUid','targetEmail',
  'targetAuthCreatedAt','activationAttemptId','issuerUid','activationStartedAt','decidedAt',
  'setupWindowExpiresAt','version','status','reason'];
const OUTCOME_AUDIT_KEYS=['schemaVersion','eventId','outcomeId','setupId','operationId',
  'actorUid','transition','occurredAt','version','reason'];
const REASONS=new Set(['ACKNOWLEDGED_ENABLE_WITH_FRESH_AUTH','ACTIVATION_DEADLINE_EXPIRED',
  'ENABLE_ACKNOWLEDGEMENT_MISSING','ENABLE_ACKNOWLEDGEMENT_INVALID',
  'CURRENT_AUTH_EVIDENCE_INVALID','CURRENT_AUTH_IDENTITY_DRIFT','CURRENT_AUTH_NOT_ENABLED',
  'CURRENT_AUTH_ALREADY_VERIFIED','CURRENT_AUTH_FACTORS_PRESENT']);

function deny(){const error=Error('New staff activation outcome Firestore store denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function hash(parts){return crypto.createHash('sha256').update(JSON.stringify(parts)).digest('hex');}
function parse(path){if(typeof path!=='string')deny();const parts=path.split('/');
  if(parts.length!==2)deny();const [collection,id]=parts;
  if(collection==='staffSetupProvenance'||collection==='staffSetupEmailSetupClaims'
    ||collection==='staffSetupEmailSetups'||collection==='staffSetupEmailSetupOutcomes'){
    if(!HEX.test(id))deny();
  }else if(collection==='staffSetupAudit'){
    if(!/^[a-f0-9]{64}_3$/.test(id))deny();
  }else if(collection==='users'){
    if(!UID.test(id))deny();
  }else if(collection==='staffSetupEmailSetupAudit'){
    if(!/^[a-f0-9]{64}_[12]$/.test(id))deny();
  }else if(collection==='staffSetupEmailSetupOutcomeAudit'){
    if(!/^[a-f0-9]{64}_1$/.test(id))deny();
  }else deny();return {collection,id};}
function bindOrigin(value,operationId){exact(value,ORIGIN_KEYS);
  if(value.schemaVersion!=='P9_NEW_STAFF_PROVENANCE_V1'||value.operationId!==operationId
    ||!UID.test(value.issuerUid)||!STAFF_UID.test(value.targetUid)
    ||typeof value.targetEmail!=='string'||value.status!=='disabled-origin-confirmed'
    ||value.version!==3||!Number.isSafeInteger(value.authCreatedAt))deny();
  return Object.freeze({operationId,issuerUid:value.issuerUid,targetUid:value.targetUid,
    targetEmail:value.targetEmail,targetAuthCreatedAt:value.authCreatedAt,
    reservedAt:value.reservedAt});}
function validateOriginAudit(value,binding){exact(value,ORIGIN_AUDIT_KEYS);
  if(value.schemaVersion!=='P9_NEW_STAFF_PROVENANCE_V1'
    ||value.eventId!==`${binding.operationId}_3`||value.operationId!==binding.operationId
    ||value.actorUid!==binding.issuerUid||value.transition!=='CONFIRM_DISABLED_ORIGIN'
    ||value.version!==3||!Number.isSafeInteger(value.occurredAt))deny();}
function validateProfile(value,binding){exact(value,PROFILE_KEYS);
  if(value.schemaVersion!=='P9_DISABLED_ORIGIN_PROFILE_V1'||value.uid!==binding.targetUid
    ||value.email!==binding.targetEmail||value.role!=='employee'||value.accessLevel!=='employee'
    ||value.accountState!=='new-staff-setup-pending'||value.disabled!==true
    ||value.registrationProvenance!=='admin-controlled-disabled-v1'
    ||value.staffSetupOperationId!==binding.operationId
    ||value.authCreatedAt!==binding.targetAuthCreatedAt)deny();}
function bindClaim(value,binding){exact(value,CLAIM_KEYS);
  if(value.schemaVersion!=='P9_EMAIL_SETUP_ORIGIN_CLAIM_V1'
    ||value.operationId!==binding.operationId||!HEX.test(value.setupId)
    ||!Number.isSafeInteger(value.createdAt))deny();return value.setupId;}
function bindSetup(value,binding,setupId){exact(value,SETUP_KEYS);
  if(value.schemaVersion!==SETUP_VERSION||value.setupId!==setupId
    ||value.setupId!==hash([SETUP_VERSION,'setup',value.operationId,value.invitationHash])
    ||value.operationId!==binding.operationId||value.targetUid!==binding.targetUid
    ||value.targetEmail!==binding.targetEmail
    ||value.targetAuthCreatedAt!==binding.targetAuthCreatedAt
    ||value.issuerUid!==binding.issuerUid||!HEX.test(value.invitationHash)
    ||value.version!==2||value.status!=='activation-outcome-unknown'
    ||!HEX.test(value.activationAttemptId)||value.enableOutcome!=='unknown'
    ||!Number.isSafeInteger(value.createdAt)||!Number.isSafeInteger(value.expiresAt)
    ||!Number.isSafeInteger(value.activationStartedAt))deny();
  return Object.freeze({...binding,setupId,invitationHash:value.invitationHash,
    createdAt:value.createdAt,expiresAt:value.expiresAt,
    activationAttemptId:value.activationAttemptId,
    activationStartedAt:value.activationStartedAt,
    outcomeId:hash([OUTCOME_VERSION,'outcome',setupId,value.activationAttemptId])});}
function validateSetupAudit(value,binding,version,transition,occurredAt){
  exact(value,SETUP_AUDIT_KEYS);
  if(value.schemaVersion!==SETUP_VERSION||value.eventId!==`${binding.setupId}_${version}`
    ||value.setupId!==binding.setupId||value.operationId!==binding.operationId
    ||value.actorUid!==binding.issuerUid||value.transition!==transition
    ||value.occurredAt!==occurredAt||value.version!==version)deny();}
function validateOutcome(value,binding){exact(value,OUTCOME_KEYS);
  if(value.schemaVersion!==OUTCOME_VERSION||value.outcomeId!==binding.outcomeId
    ||value.setupId!==binding.setupId||value.operationId!==binding.operationId
    ||value.targetUid!==binding.targetUid||value.targetEmail!==binding.targetEmail
    ||value.targetAuthCreatedAt!==binding.targetAuthCreatedAt
    ||value.activationAttemptId!==binding.activationAttemptId
    ||value.issuerUid!==binding.issuerUid
    ||value.activationStartedAt!==binding.activationStartedAt||value.version!==1
    ||!Number.isSafeInteger(value.decidedAt)||!Number.isSafeInteger(value.setupWindowExpiresAt)
    ||!REASONS.has(value.reason)
    ||value.status==='enable-acknowledged-setup-window'
      &&value.reason!=='ACKNOWLEDGED_ENABLE_WITH_FRESH_AUTH'
    ||value.status==='activation-quarantined'
      &&value.reason==='ACKNOWLEDGED_ENABLE_WITH_FRESH_AUTH'
    ||value.status!=='enable-acknowledged-setup-window'
      &&value.status!=='activation-quarantined')deny();}
function validateOutcomeAudit(value,binding,outcome){exact(value,OUTCOME_AUDIT_KEYS);
  const transition=outcome.status==='enable-acknowledged-setup-window'
    ?'CONFIRM_LIMITED_SETUP_WINDOW':'QUARANTINE_ACTIVATION';
  if(value.schemaVersion!==OUTCOME_VERSION||value.eventId!==`${binding.outcomeId}_1`
    ||value.outcomeId!==binding.outcomeId||value.setupId!==binding.setupId
    ||value.operationId!==binding.operationId||value.actorUid!==binding.issuerUid
    ||value.transition!==transition||value.occurredAt!==outcome.decidedAt
    ||value.version!==1||value.reason!==outcome.reason)deny();}

function createNewStaffEmailSetupActivationOutcomeFirestoreStore({firestore}={}){
  if(typeof firestore?.runTransaction!=='function'||typeof firestore?.collection!=='function')
    throw new TypeError('Trusted Firestore dependency required.');
  const ref=path=>{const {collection,id}=parse(path);const value=firestore.collection(collection)?.doc?.(id);
    if(!value||value.path!==path)deny();return value;};
  async function get(path){try{const parsed=parse(path);
      if(parsed.collection!=='staffSetupProvenance')deny();
      const snapshot=await ref(path).get();if(typeof snapshot?.exists!=='boolean')deny();
      return snapshot.exists?snapshot.data():null;}catch{deny();}}
  async function runTransaction(callback){if(typeof callback!=='function')deny();
    try{return await firestore.runTransaction(async nativeTx=>{
      if(typeof nativeTx?.get!=='function'||typeof nativeTx?.create!=='function')deny();
      let binding=null,initialPath=null,setupId=null,outcomeId=null,poisoned=false,writeStep=0;
      let outcomeValue=null,outcomeAuditValue=null,pendingOutcome=null;
      let setupValidated=false;
      const requested=new Set(),completed=new Set(),values=new Map();
      const reject=()=>{poisoned=true;deny();};
      const basePaths=()=>[initialPath,`staffSetupAudit/${binding.operationId}_3`,
        `users/${binding.targetUid}`,`staffSetupEmailSetupClaims/${binding.operationId}`];
      const setupPaths=()=>[`staffSetupEmailSetups/${setupId}`,
        `staffSetupEmailSetupAudit/${setupId}_1`,`staffSetupEmailSetupAudit/${setupId}_2`];
      const outcomePaths=()=>[`staffSetupEmailSetupOutcomes/${outcomeId}`,
        `staffSetupEmailSetupOutcomeAudit/${outcomeId}_1`];
      const complete=paths=>paths.every(path=>path&&completed.has(path));
      const validateSetupClosure=()=>{
        if(setupValidated||!binding?.setupId||!complete(setupPaths()))return;
        validateSetupAudit(values.get(`staffSetupEmailSetupAudit/${setupId}_1`),binding,1,
          'RESERVE_EMAIL_SETUP',binding.createdAt);
        validateSetupAudit(values.get(`staffSetupEmailSetupAudit/${setupId}_2`),binding,2,
          'FENCE_ACTIVATION_ATTEMPT',binding.activationStartedAt);
        setupValidated=true;
      };
      const tx=Object.freeze({
        get:async path=>{
          if(poisoned||writeStep!==0||requested.has(path))reject();
          let parsed;try{parsed=parse(path);}catch{reject();}const {collection,id}=parsed;
          if(binding===null){if(collection!=='staffSetupProvenance'||initialPath!==null)reject();
            initialPath=path;
          }else if(collection==='staffSetupAudit'&&id===`${binding.operationId}_3`
            ||collection==='users'&&id===binding.targetUid
            ||collection==='staffSetupEmailSetupClaims'&&id===binding.operationId){/* allowed */
          }else if(setupId!==null&&(collection==='staffSetupEmailSetups'&&id===setupId
            ||collection==='staffSetupEmailSetupAudit'
              &&(id===`${setupId}_1`||id===`${setupId}_2`))){/* allowed */
          }else if(outcomeId!==null&&setupValidated
            &&(collection==='staffSetupEmailSetupOutcomes'&&id===outcomeId
              ||collection==='staffSetupEmailSetupOutcomeAudit'&&id===`${outcomeId}_1`)){
            /* allowed */
          }else reject();
          requested.add(path);
          try{const snapshot=await nativeTx.get(ref(path));
            if(typeof snapshot?.exists!=='boolean')reject();
            const value=snapshot.exists?snapshot.data():null;
            if(binding===null){if(value===null)reject();binding=bindOrigin(value,id);}
            else if(collection==='staffSetupAudit'){if(value===null)reject();
              validateOriginAudit(value,binding);}
            else if(collection==='users'){if(value===null)reject();validateProfile(value,binding);}
            else if(collection==='staffSetupEmailSetupClaims'){if(value===null)reject();
              setupId=bindClaim(value,binding);}
            else if(collection==='staffSetupEmailSetups'){if(value===null)reject();
              binding=bindSetup(value,binding,setupId);outcomeId=binding.outcomeId;}
            else if(collection==='staffSetupEmailSetupAudit'){if(value===null)reject();}
            else if(collection==='staffSetupEmailSetupOutcomes'){
              if(value!==null)validateOutcome(value,binding);outcomeValue=value;}
            else if(collection==='staffSetupEmailSetupOutcomeAudit')outcomeAuditValue=value;
            values.set(path,value);completed.add(path);validateSetupClosure();return value;
          }catch{reject();}
        },
        create:(path,value)=>{
          if(poisoned||!binding||!setupValidated
            ||!complete([...basePaths(),...setupPaths(),...outcomePaths()]))
            reject();
          if(writeStep===0){
            if(outcomeValue!==null||outcomeAuditValue!==null
              ||path!==`staffSetupEmailSetupOutcomes/${outcomeId}`)reject();
            validateOutcome(value,binding);pendingOutcome=value;
            nativeTx.create(ref(path),value);writeStep=1;return;
          }
          if(writeStep===1){
            if(path!==`staffSetupEmailSetupOutcomeAudit/${outcomeId}_1`)reject();
            validateOutcomeAudit(value,binding,pendingOutcome);
            nativeTx.create(ref(path),value);writeStep=2;return;
          }
          reject();
        }
      });
      const result=await callback(tx);
      if(poisoned||!binding||!setupValidated
        ||!complete([...basePaths(),...setupPaths(),...outcomePaths()]))deny();
      if(writeStep===0){if(outcomeValue===null||outcomeAuditValue===null)deny();
        validateOutcome(outcomeValue,binding);validateOutcomeAudit(outcomeAuditValue,binding,
          outcomeValue);}
      else if(writeStep!==2)deny();
      return result;
    });}catch{deny();}}
  return Object.freeze({get,runTransaction});
}

module.exports={createNewStaffEmailSetupActivationOutcomeFirestoreStore};
