'use strict';

const { createPrivilegedFactorRecoveryTransactionAdapter, PROOF_SCHEMA } =
  require('./privileged-factor-recovery-transaction-adapter');
const { createPrivilegedFactorRecoveryMechanism } = require('./privileged-factor-recovery-mechanism');

const ACTION_KIND=Object.freeze({'lost-factor-recovery':'recovery-code','emergency-recovery':'offline-identity'});
function deny(){const error=new Error('Privileged factor recovery service denied.');error.code='permission-denied';throw error;}
function exact(value,names){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...names].sort().join('|'))deny();return value;}
function uid(value){if(typeof value!=='string'||!/^[A-Za-z0-9:_-]{1,128}$/.test(value))deny();return value;}
function oid(value){if(typeof value!=='string'||!/^[a-f0-9]{64}$/.test(value))deny();return value;}
function pid(value){if(typeof value!=='string'||!/^[A-Za-z0-9_-]{22,96}$/.test(value))deny();return value;}
function proof(value,id,expected){exact(value,['schemaVersion','proofId','kind','operationId','requestFingerprint',
  'subjectUid','verifiedAt','expiresAt','verifierUid','state','consumedAt','consumedByOperationId']);
  if(value.schemaVersion!==PROOF_SCHEMA||pid(value.proofId)!==id||value.state!=='available'
    ||value.consumedAt!==null||value.consumedByOperationId!==null||value.operationId!==expected.operationId
    ||value.requestFingerprint!==expected.requestFingerprint||value.subjectUid!==expected.subjectUid
    ||value.kind!==expected.kind||!Number.isSafeInteger(value.verifiedAt)||!Number.isSafeInteger(value.expiresAt))deny();
  uid(value.verifierUid);return Object.freeze({proofId:value.proofId,kind:value.kind,operationId:value.operationId,
    requestFingerprint:value.requestFingerprint,subjectUid:value.subjectUid,verifiedAt:value.verifiedAt,
    expiresAt:value.expiresAt,verifierUid:value.verifierUid});}

function createPrivilegedFactorRecoveryService({db,authApi,now=()=>Math.floor(Date.now()/1000)}={}){
  if(!db||typeof db.collection!=='function'||typeof db.runTransaction!=='function'||!authApi
    ||typeof authApi.getUser!=='function'||typeof authApi.updateUser!=='function'
    ||typeof authApi.revokeRefreshTokens!=='function'||typeof now!=='function')deny();
  return Object.freeze({recover:async input=>{try{
    exact(input,Object.hasOwn(input??{},'leaseId')?['operationId','subjectUid','action','proofId','leaseId']:
      ['operationId','subjectUid','action','proofId']);oid(input.operationId);uid(input.subjectUid);
    if(!Object.hasOwn(ACTION_KIND,input.action)||!(input.proofId===null||typeof input.proofId==='string'))deny();
    if(input.proofId!==null)pid(input.proofId);
    const leaseId=input.leaseId??null;if(leaseId!==null&&(input.proofId!==null||typeof leaseId!=='string'
      ||!/^[A-Za-z0-9_-]{22}$/.test(leaseId)))deny();
    const scopedAuth=Object.freeze({getUser:async id=>authApi.getUser(uid(id)),
      updateUser:async(id,value)=>{if(id!==input.subjectUid)deny();exact(value,['multiFactor']);
        if(value.multiFactor!==null)deny();return authApi.updateUser(id,{multiFactor:null});},
      revokeRefreshTokens:async id=>{if(id!==input.subjectUid)deny();return authApi.revokeRefreshTokens(id);}});
    const adapter=createPrivilegedFactorRecoveryTransactionAdapter({db,authApi:scopedAuth,now});
    const proofVerifier=Object.freeze({verify:async(value,expected)=>{exact(value,['proofId']);
      const id=pid(value.proofId);exact(expected,['operationId','requestFingerprint','subjectUid','kind']);
      const snap=await db.collection('privilegedFactorRecoveryProofs').doc(id).get();
      if(!snap.exists)deny();return proof(snap.data(),id,expected);}});
    const mechanism=createPrivilegedFactorRecoveryMechanism({adapter,proofVerifier,authApi:scopedAuth,now});
    const result=await mechanism.execute({request:{operationId:input.operationId,subjectUid:input.subjectUid,
      action:input.action,leaseId},proof:input.proofId===null?null:{proofId:input.proofId}});
    exact(result,['status','duplicate']);if(!['ENROLL_NEW_FACTOR_REQUIRED','RECOVERY_QUEUED'].includes(result.status)
      ||typeof result.duplicate!=='boolean')deny();return Object.freeze({...result});
  }catch{deny();}}});
}

module.exports={createPrivilegedFactorRecoveryService};
