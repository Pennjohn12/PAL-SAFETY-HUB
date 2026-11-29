'use strict';

// Structural Firestore binding only. Policy and authority remain in the fence
// adapter; this module is not imported by an endpoint or deployment entrypoint.
const HEX=/^[a-f0-9]{64}$/;
const UID=/^[A-Za-z0-9:_-]{1,128}$/;
const RECORD_KEYS=['schemaVersion','operationId','intentFingerprint','issuerUid','targetUid',
  'targetEmail','intendedRole','idempotencyKey','reservedAt','version','status',
  'authCreatedAt','receiptHash','invitationId','claimFingerprint','consumedReason'];
function deny(){const error=new Error('New staff creation fence store denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function parts(path){
  if(typeof path!=='string')deny();const value=path.split('/');
  if(value.length!==2)deny();const [collection,id]=value;
  if(collection==='staffSetupProvenance'){if(!HEX.test(id))deny();}
  else if(collection==='staffSetupAudit'){if(!/^[a-f0-9]{64}_2$/.test(id))deny();}
  else if(collection==='users'){if(!UID.test(id))deny();}
  else deny();return {collection,id};
}
function bindRecord(value,operationId){
  exact(value,RECORD_KEYS);
  if(value.operationId!==operationId||!UID.test(value.issuerUid)
    ||!UID.test(value.targetUid)||typeof value.targetEmail!=='string')deny();
  return {operationId,issuerUid:value.issuerUid,targetUid:value.targetUid,
    targetEmail:value.targetEmail};
}
function sameBinding(value,binding){
  exact(value,RECORD_KEYS);
  if(value.operationId!==binding.operationId||value.issuerUid!==binding.issuerUid
    ||value.targetUid!==binding.targetUid||value.targetEmail!==binding.targetEmail)deny();
}
function createNewStaffCreationFenceFirestoreStore({firestore}={}){
  if(typeof firestore?.runTransaction!=='function'||typeof firestore?.collection!=='function')
    throw new TypeError('Trusted Firestore dependency required.');
  const doc=path=>{const {collection,id}=parts(path);
    const ref=firestore.collection(collection)?.doc?.(id);
    if(!ref||ref.path!==path)deny();return ref;};
  async function get(path){
    try{const snapshot=await doc(path).get();
      if(typeof snapshot?.exists!=='boolean')deny();
      return snapshot.exists?snapshot.data():null;
    }catch{deny();}
  }
  async function runTransaction(callback){
    if(typeof callback!=='function')deny();
    try{return await firestore.runTransaction(async nativeTx=>{
      if(typeof nativeTx?.get!=='function'||typeof nativeTx.update!=='function'
        ||typeof nativeTx.create!=='function')deny();
      let binding=null,writeStep=0;const read=new Set();
      const tx=Object.freeze({
        get:async path=>{
          if(writeStep!==0)deny();const {collection,id}=parts(path);
          if(binding===null&&collection!=='staffSetupProvenance')deny();
          if(binding!==null
            &&(collection==='staffSetupProvenance'&&id!==binding.operationId
              ||collection==='users'&&id!==binding.issuerUid
              ||collection==='staffSetupAudit'&&id!==`${binding.operationId}_2`))deny();
          const snapshot=await nativeTx.get(doc(path));
          if(typeof snapshot?.exists!=='boolean')deny();
          const value=snapshot.exists?snapshot.data():null;
          if(collection==='staffSetupProvenance'){
            if(value===null)deny();const next=bindRecord(value,id);
            if(binding&&Object.keys(next).some(key=>next[key]!==binding[key]))deny();
            binding=next;
          }
          read.add(path);return value;
        },
        update:(path,value)=>{
          if(writeStep!==0||!binding||path!==`staffSetupProvenance/${binding.operationId}`
            ||!read.has(path)||!read.has(`users/${binding.issuerUid}`)
            ||!read.has(`staffSetupAudit/${binding.operationId}_2`))deny();
          sameBinding(value,binding);
          if(value.status!=='auth-create-fenced'||value.version!==2
            ||value.authCreatedAt!==null||value.receiptHash!==null
            ||value.invitationId!==null||value.claimFingerprint!==null
            ||value.consumedReason!==null)deny();
          nativeTx.update(doc(path),value);writeStep=1;
        },
        create:(path,value)=>{
          if(writeStep!==1||!binding||path!==`staffSetupAudit/${binding.operationId}_2`
            ||!read.has(path))deny();
          exact(value,['schemaVersion','eventId','operationId','actorUid','transition',
            'occurredAt','version']);
          if(value.eventId!==`${binding.operationId}_2`
            ||value.operationId!==binding.operationId||value.actorUid!==binding.issuerUid
            ||value.transition!=='FENCE_CREATION'||value.version!==2)deny();
          nativeTx.create(doc(path),value);writeStep=2;
        }
      });
      const result=await callback(tx);
      if(writeStep===1)deny();
      return result;
    });}catch{deny();}
  }
  return Object.freeze({get,runTransaction});
}
module.exports={createNewStaffCreationFenceFirestoreStore};
