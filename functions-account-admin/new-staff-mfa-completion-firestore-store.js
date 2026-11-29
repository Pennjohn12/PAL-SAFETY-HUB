'use strict';

// Structural Firestore binding only. The completion adapter/policy supplies
// authority; this module is not imported by an endpoint or deployed wiring.
const {validateInvitationRecord}=require('./privileged-role-setup-invitation-policy');
const HEX=/^[a-f0-9]{64}$/;
const UID=/^[A-Za-z0-9:_-]{1,128}$/;
function deny(){const error=new Error('New staff Firestore store denied.');
  error.code='permission-denied';throw error;}
function pathParts(path){
  if(typeof path!=='string')deny();
  const parts=path.split('/');
  if(parts.length!==2)deny();
  const [collection,id]=parts;
  if(collection==='staffSetupInvitations'||collection==='staffSetupProvenance'){
    if(!HEX.test(id))deny();
  }else if(collection==='staffSetupAudit'){
    if(!/^[a-f0-9]{64}_3$/.test(id))deny();
  }else if(collection==='users'){
    if(!UID.test(id))deny();
  }else deny();
  return {collection,id};
}
function createNewStaffMfaCompletionFirestoreStore({firestore}={}){
  if(typeof firestore?.runTransaction!=='function'||typeof firestore?.collection!=='function')
    throw new TypeError('Trusted Firestore dependency required.');
  const doc=path=>{
    const {collection,id}=pathParts(path);
    const ref=firestore.collection(collection)?.doc?.(id);
    if(!ref||ref.path!==path)deny();
    return ref;
  };
  return Object.freeze({
    runTransaction:callback=>{
      if(typeof callback!=='function')deny();
      return firestore.runTransaction(async nativeTx=>{
        if(typeof nativeTx?.get!=='function'||typeof nativeTx?.update!=='function'
          ||typeof nativeTx?.create!=='function')deny();
        const read=new Set();
        let invitationId=null,binding=null,invitationMissing=false,writeStep=0;
        const tx=Object.freeze({
          get:async path=>{
            const {collection,id}=pathParts(path);
            if(writeStep!==0)deny(); // Firestore disallows reads after writes.
            if(invitationId===null&&collection!=='staffSetupInvitations')deny();
            if(collection==='staffSetupInvitations'){
              if(invitationId!==null&&invitationId!==id)deny();
              invitationId=id;
            }
            else if(!binding
              ||(collection==='staffSetupProvenance'&&id!==binding.provenanceId)
              ||(collection==='users'&&id!==binding.targetUid&&id!==binding.issuerUid)
              ||(collection==='staffSetupAudit'&&id!==`${invitationId}_3`))deny();
            const snapshot=await nativeTx.get(doc(path));
            if(typeof snapshot?.exists!=='boolean')deny();
            const value=snapshot.exists?snapshot.data():null;
            if(collection==='staffSetupInvitations'&&binding&&value===null)deny();
            if(collection==='staffSetupInvitations'&&value!==null){
              if(invitationMissing)deny();
              const current=validateInvitationRecord(value);
              if(current.invitationId!==id)deny();
              const next={invitationId:id,provenanceId:current.provenanceId,
                targetUid:current.targetUid,issuerUid:current.issuerUid};
              if(binding&&Object.keys(next).some(key=>binding[key]!==next[key]))deny();
              binding=next;
            }else if(collection==='staffSetupInvitations')invitationMissing=true;
            read.add(path);
            return value;
          },
          update:(path,value)=>{
            if(writeStep!==0||!binding
              ||path!==`staffSetupInvitations/${invitationId}`||!read.has(path))deny();
            const next=validateInvitationRecord(value);
            if(next.invitationId!==binding.invitationId
              ||next.provenanceId!==binding.provenanceId
              ||next.targetUid!==binding.targetUid||next.issuerUid!==binding.issuerUid)deny();
            nativeTx.update(doc(path),value);
            writeStep=1;
          },
          create:(path,value)=>{
            if(writeStep!==1||!binding
              ||path!==`staffSetupAudit/${invitationId}_3`||!read.has(path))deny();
            if(!value||typeof value!=='object'||Array.isArray(value)
              ||value.invitationId!==invitationId||value.eventId!==`${invitationId}_3`)deny();
            nativeTx.create(doc(path),value);
            writeStep=2;
          }
        });
        const result=await callback(tx);
        if(writeStep===1)deny(); // Never commit only half of confirmation.
        return result;
      });
    }
  });
}
module.exports={createNewStaffMfaCompletionFirestoreStore};
