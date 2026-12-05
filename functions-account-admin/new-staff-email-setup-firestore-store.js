'use strict';

// Structural Firestore binding only. Policy and provider evidence remain in the
// adapter. Callback-local state is recreated for every native transaction try.
const HEX=/^[a-f0-9]{64}$/;
const UID=/^[A-Za-z0-9:_-]{1,128}$/;
const STAFF_UID=/^staff_[a-f0-9]{48}$/;
const ORIGIN_KEYS=['schemaVersion','operationId','intentFingerprint','issuerUid','targetUid',
  'targetEmail','intendedRole','idempotencyKey','reservedAt','version','status',
  'authCreatedAt','receiptHash','invitationId','claimFingerprint','consumedReason'];
const CLAIM_KEYS=['schemaVersion','operationId','setupId','createdAt'];
const SETUP_KEYS=['schemaVersion','setupId','operationId','targetUid','targetEmail',
  'targetAuthCreatedAt','invitationHash','issuerUid','createdAt','expiresAt','version','status',
  'activationAttemptId','activationStartedAt','enableOutcome'];
const EVENT_KEYS=['schemaVersion','eventId','setupId','operationId','actorUid','transition',
  'occurredAt','version'];
function deny(){const error=Error('New staff email setup Firestore store denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function parse(path){if(typeof path!=='string')deny();const parts=path.split('/');
  if(parts.length!==2)deny();const [collection,id]=parts;
  if(collection==='staffSetupProvenance'||collection==='staffSetupEmailSetupClaims'){
    if(!HEX.test(id))deny();
  }else if(collection==='staffSetupAudit'){
    if(!/^[a-f0-9]{64}_3$/.test(id))deny();
  }else if(collection==='users'){
    if(!UID.test(id))deny();
  }else if(collection==='staffSetupEmailSetups'){
    if(!HEX.test(id))deny();
  }else if(collection==='staffSetupEmailSetupAudit'){
    if(!/^[a-f0-9]{64}_[12]$/.test(id))deny();
  }else deny();return {collection,id};}
function bindOrigin(value,operationId){exact(value,ORIGIN_KEYS);
  if(value.operationId!==operationId||!UID.test(value.issuerUid)
    ||!STAFF_UID.test(value.targetUid)||typeof value.targetEmail!=='string'
    ||value.status!=='disabled-origin-confirmed'||value.version!==3)deny();
  return Object.freeze({operationId,issuerUid:value.issuerUid,targetUid:value.targetUid,
    targetEmail:value.targetEmail,targetAuthCreatedAt:value.authCreatedAt});}
function bindClaim(value,binding){exact(value,CLAIM_KEYS);
  if(value.operationId!==binding.operationId||!HEX.test(value.setupId)
    ||!Number.isSafeInteger(value.createdAt))deny();return value.setupId;}
function validateSetup(value,binding,setupId,version){exact(value,SETUP_KEYS);
  if(value.setupId!==setupId||value.operationId!==binding.operationId
    ||value.targetUid!==binding.targetUid||value.targetEmail!==binding.targetEmail
    ||value.targetAuthCreatedAt!==binding.targetAuthCreatedAt
    ||value.issuerUid!==binding.issuerUid||!HEX.test(value.invitationHash)
    ||value.version!==version||!Number.isSafeInteger(value.createdAt)
    ||!Number.isSafeInteger(value.expiresAt))deny();
  if(version===1&&(value.status!=='invitation-reserved'||value.activationAttemptId!==null
    ||value.activationStartedAt!==null||value.enableOutcome!==null))deny();
  if(version===2&&(value.status!=='activation-outcome-unknown'
    ||!HEX.test(value.activationAttemptId)||!Number.isSafeInteger(value.activationStartedAt)
    ||value.enableOutcome!=='unknown'))deny();}
function validateAudit(value,binding,setupId,version,transition){exact(value,EVENT_KEYS);
  if(value.eventId!==`${setupId}_${version}`||value.setupId!==setupId
    ||value.operationId!==binding.operationId||value.actorUid!==binding.issuerUid
    ||value.transition!==transition||value.version!==version
    ||!Number.isSafeInteger(value.occurredAt))deny();}

function createNewStaffEmailSetupFirestoreStore({firestore}={}){
  if(typeof firestore?.runTransaction!=='function'||typeof firestore?.collection!=='function')
    throw new TypeError('Trusted Firestore dependency required.');
  const ref=path=>{const {collection,id}=parse(path);
    const value=firestore.collection(collection)?.doc?.(id);
    if(!value||value.path!==path)deny();return value;};
  async function get(path){try{const parsed=parse(path);
      if(parsed.collection!=='staffSetupProvenance')deny();
      const snapshot=await ref(path).get();if(typeof snapshot?.exists!=='boolean')deny();
      return snapshot.exists?snapshot.data():null;}catch{deny();}}
  async function runTransaction(callback){if(typeof callback!=='function')deny();
    try{return await firestore.runTransaction(async nativeTx=>{
      if(typeof nativeTx?.get!=='function'||typeof nativeTx?.create!=='function'
        ||typeof nativeTx?.update!=='function')deny();
      let binding=null,initialPath=null,setupId=null,claimAbsent=null,writeMode=null,writeStep=0;
      let poisoned=false;const requested=new Set(),completed=new Set();
      const reject=()=>{poisoned=true;deny();};
      const baseRequired=()=>[initialPath,`staffSetupAudit/${binding.operationId}_3`,
        `users/${binding.targetUid}`,`users/${binding.issuerUid}`,
        `staffSetupEmailSetupClaims/${binding.operationId}`];
      const setupRequired=()=>[`staffSetupEmailSetups/${setupId}`,
        `staffSetupEmailSetupAudit/${setupId}_1`,`staffSetupEmailSetupAudit/${setupId}_2`];
      const allCompleted=paths=>paths.every(path=>path&&completed.has(path));
      const tx=Object.freeze({
        get:async path=>{
          if(poisoned||writeStep!==0||requested.has(path))reject();
          let parsed;try{parsed=parse(path);}catch{reject();}const {collection,id}=parsed;
          if(binding===null){if(collection!=='staffSetupProvenance'||initialPath!==null)reject();
            initialPath=path;
          }else{
            const allowed=collection==='staffSetupAudit'&&id===`${binding.operationId}_3`
              ||collection==='users'&&(id===binding.targetUid||id===binding.issuerUid)
              ||collection==='staffSetupEmailSetupClaims'&&id===binding.operationId
              ||setupId!==null&&collection==='staffSetupEmailSetups'&&id===setupId
              ||setupId!==null&&collection==='staffSetupEmailSetupAudit'
                &&(id===`${setupId}_1`||id===`${setupId}_2`);
            if(!allowed)reject();
          }
          requested.add(path);
          try{const snapshot=await nativeTx.get(ref(path));
            if(typeof snapshot?.exists!=='boolean')reject();
            const value=snapshot.exists?snapshot.data():null;
            if(binding===null){if(value===null)reject();binding=bindOrigin(value,id);}
            if(collection==='staffSetupEmailSetupClaims'){
              claimAbsent=value===null;if(value!==null)setupId=bindClaim(value,binding);}
            completed.add(path);return value;
          }catch{reject();}
        },
        create:(path,value)=>{
          if(poisoned||!binding||!allCompleted(baseRequired()))reject();
          if(writeStep===0){
            if(claimAbsent!==true||path!==`staffSetupEmailSetupClaims/${binding.operationId}`)
              reject();
            setupId=bindClaim(value,binding);nativeTx.create(ref(path),value);
            writeMode='reserve';writeStep=1;return;
          }
          if(writeMode==='reserve'&&writeStep===1){
            if(path!==`staffSetupEmailSetups/${setupId}`)reject();
            validateSetup(value,binding,setupId,1);nativeTx.create(ref(path),value);
            writeStep=2;return;
          }
          if(writeMode==='reserve'&&writeStep===2){
            if(path!==`staffSetupEmailSetupAudit/${setupId}_1`)reject();
            validateAudit(value,binding,setupId,1,'RESERVE_EMAIL_SETUP');
            nativeTx.create(ref(path),value);writeStep=3;return;
          }
          if(writeMode==='activation'&&writeStep===1){
            if(path!==`staffSetupEmailSetupAudit/${setupId}_2`)reject();
            validateAudit(value,binding,setupId,2,'FENCE_ACTIVATION_ATTEMPT');
            nativeTx.create(ref(path),value);writeStep=2;return;
          }
          reject();
        },
        update:(path,value)=>{
          if(poisoned||writeStep!==0||!binding||claimAbsent!==false||setupId===null
            ||!allCompleted(baseRequired())||!allCompleted(setupRequired())
            ||path!==`staffSetupEmailSetups/${setupId}`)reject();
          validateSetup(value,binding,setupId,2);nativeTx.update(ref(path),value);
          writeMode='activation';writeStep=1;
        }
      });
      const result=await callback(tx);
      if(poisoned||writeStep!==0&&!(writeMode==='reserve'&&writeStep===3)
        &&!(writeMode==='activation'&&writeStep===2))deny();
      return result;
    });}catch{deny();}}
  return Object.freeze({get,runTransaction});
}
module.exports={createNewStaffEmailSetupFirestoreStore};
