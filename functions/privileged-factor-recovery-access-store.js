'use strict';

const crypto=require('node:crypto');
const {validatePrivilegedFactorRecoveryOperation}=require('./privileged-factor-recovery-proof-issuer');
const LIMIT_SCHEMA='P9_RECOVERY_INVOCATION_LIMIT_V1';
const BINDING_SCHEMA='P9_RECOVERY_CAPABILITY_BINDING_V1';
const CAPABILITY_SCHEMA='P9_RECOVERY_CAPABILITY_RECORD_V1';
const REPLACEMENT_COOLDOWN_SECONDS=15;
function deny(){const error=new Error('Privileged factor recovery access denied.');error.code='permission-denied';throw error;}
function exact(value,names){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...names].sort().join('|'))deny();return value;}
function uid(value){if(typeof value!=='string'||!/^[A-Za-z0-9:_-]{1,128}$/.test(value))deny();return value;}
function oid(value){if(typeof value!=='string'||!/^[a-f0-9]{64}$/.test(value))deny();return value;}
function opaque(value){if(typeof value!=='string'||!/[A-Za-z0-9_-]{22}/.test(value)||value.length!==22)deny();return value;}
function keyId(value){if(typeof value!=='string'||!/^[A-Za-z0-9_-]{1,64}$/.test(value))deny();return value;}
function epoch(value){if(!Number.isSafeInteger(value)||value<1)deny();return value;}
function currentTime(now){try{return epoch(now());}catch{deny();}}
function pepper(value){exact(value,['keyId','key']);keyId(value.keyId);
  if(!(value.key instanceof Uint8Array)||value.key.byteLength<32||value.key.byteLength>64)deny();
  return{keyId:value.keyId,key:Buffer.from(value.key)};}
function parseHandle(value){if(typeof value!=='string')deny();const match=/^P9C1-([A-Za-z0-9_-]{22})-([A-Za-z0-9_-]{43})$/.exec(value);
  if(!match)deny();return{capabilityId:match[1],secret:match[2]};}
function digest(key,op,generation,id,secret){return crypto.createHmac('sha256',key)
  .update(JSON.stringify([CAPABILITY_SCHEMA,op.operationId,op.subjectUid,op.action,generation,id,secret]),'utf8').digest('base64url');}
function equal(left,right){if(typeof left!=='string'||typeof right!=='string'||left.length!==43||right.length!==43)deny();
  return crypto.timingSafeEqual(Buffer.from(left,'ascii'),Buffer.from(right,'ascii'));}
function limitRecord(value,subjectUid,action){exact(value,['schemaVersion','subjectUid','action','windowStartedAt','resetAt','count','limit']);
  if(value.schemaVersion!==LIMIT_SCHEMA||value.subjectUid!==subjectUid||value.action!==action
    ||value.limit!==3||!Number.isSafeInteger(value.count)||value.count<1||value.count>3)deny();
  epoch(value.windowStartedAt);epoch(value.resetAt);if(value.resetAt-value.windowStartedAt!==3600)deny();return value;}
function binding(value,op){exact(value,['schemaVersion','operationId','requestFingerprint','subjectUid','action','generation',
  'currentCapabilityId','updatedAt','replacementAllowedAt']);
  if(value.schemaVersion!==BINDING_SCHEMA||value.operationId!==op.operationId||value.requestFingerprint!==op.operationId
    ||value.subjectUid!==op.subjectUid||value.action!==op.action||!Number.isSafeInteger(value.generation)||value.generation<1
    ||opaque(value.currentCapabilityId)!==value.currentCapabilityId)deny();epoch(value.updatedAt);epoch(value.replacementAllowedAt);
  if(value.replacementAllowedAt-value.updatedAt!==REPLACEMENT_COOLDOWN_SECONDS)deny();return value;}
function record(value,op,expectedBinding=null){exact(value,['schemaVersion','capabilityId','generation','operationId',
  'requestFingerprint','subjectUid','action','pepperKeyId','verifier','issuedAt','expiresAt','state','revokedAt',
  'replacedByCapabilityId','consumedAt']);
  if(value.schemaVersion!==CAPABILITY_SCHEMA||opaque(value.capabilityId)!==value.capabilityId
    ||value.operationId!==op.operationId||value.requestFingerprint!==op.operationId||value.subjectUid!==op.subjectUid
    ||value.action!==op.action||!Number.isSafeInteger(value.generation)||value.generation<1
    ||keyId(value.pepperKeyId)!==value.pepperKeyId
    ||typeof value.verifier!=='string'||!/[A-Za-z0-9_-]{43}/.test(value.verifier)||value.verifier.length!==43
    ||!['available','revoked','claimed','consumed'].includes(value.state))deny();
  epoch(value.issuedAt);epoch(value.expiresAt);if(value.expiresAt<=value.issuedAt||value.expiresAt-value.issuedAt>300
    ||value.issuedAt<op.createdAt||value.expiresAt>op.expiresAt)deny();
  if(value.state==='available'){if(value.revokedAt!==null||value.replacedByCapabilityId!==null||value.consumedAt!==null)deny();}
  else if(value.state==='revoked'){epoch(value.revokedAt);opaque(value.replacedByCapabilityId);if(value.consumedAt!==null)deny();}
  else {epoch(value.consumedAt);if(value.revokedAt!==null||value.replacedByCapabilityId!==null)deny();}
  if(expectedBinding&&(value.capabilityId!==expectedBinding.currentCapabilityId
    ||value.generation!==expectedBinding.generation))deny();return value;}

function createPrivilegedFactorRecoveryAccessStore({db,pepperStore,randomBytes,
  now=()=>Math.floor(Date.now()/1000)}={}){
  if(!db||typeof db.collection!=='function'||typeof db.runTransaction!=='function'||!pepperStore
    ||typeof pepperStore.getActive!=='function'||typeof pepperStore.getById!=='function'
    ||typeof randomBytes!=='function'||typeof now!=='function')deny();
  return Object.freeze({
    consume:async input=>{try{exact(input,['subjectUid','action','limit','windowSeconds']);const subjectUid=uid(input.subjectUid);
      if(input.action!=='rotate-recovery-codes'||input.limit!==3||input.windowSeconds!==3600)deny();
      const ref=db.collection('privilegedFactorRecoveryInvocationLimits').doc(`${subjectUid}_rotate-recovery-codes`);
      return await db.runTransaction(async tx=>{const snap=await tx.get(ref),current=currentTime(now);let start=current,count=0;
        if(snap.exists){const stored=limitRecord(snap.data(),subjectUid,input.action);if(current<stored.resetAt){start=stored.windowStartedAt;count=stored.count;}}
        const resetAt=start+3600;if(count>=3)return Object.freeze({allowed:false,remaining:0,resetAt});
        const next=count+1,value={schemaVersion:LIMIT_SCHEMA,subjectUid,action:input.action,windowStartedAt:start,
          resetAt,count:next,limit:3};if(snap.exists)tx.set(ref,value);else tx.create(ref,value);
        return Object.freeze({allowed:true,remaining:3-next,resetAt});});}catch{deny();}},
    issueCapability:async input=>{try{exact(input,['operationId','subjectUid','action','actorUid']);oid(input.operationId);uid(input.subjectUid);uid(input.actorUid);
      if(!['lost-factor-recovery','emergency-recovery'].includes(input.action))deny();const active=pepper(await pepperStore.getActive());
      const idBytes=randomBytes(16),secretBytes=randomBytes(32);if(!(idBytes instanceof Uint8Array)||idBytes.byteLength!==16
        ||!(secretBytes instanceof Uint8Array)||secretBytes.byteLength!==32)deny();
      const candidateId=Buffer.from(idBytes).toString('base64url'),secret=Buffer.from(secretBytes).toString('base64url');opaque(candidateId);
      const opRef=db.collection('privilegedFactorOperations').doc(input.operationId),
        bindingRef=db.collection('privilegedFactorRecoveryCapabilityBindings').doc(input.operationId),
        limitRef=db.collection('privilegedFactorRecoveryInvocationLimits').doc(`${input.actorUid}_issue-recovery-capability`),
        candidateRef=db.collection('privilegedFactorRecoveryCapabilities').doc(candidateId);
      return await db.runTransaction(async tx=>{const [opSnap,bindingSnap,collision,limitSnap]=await Promise.all([tx.get(opRef),tx.get(bindingRef),tx.get(candidateRef),tx.get(limitRef)]);
        const current=currentTime(now);
        if(!opSnap.exists||collision.exists)deny();const op=validatePrivilegedFactorRecoveryOperation(opSnap.data(),input.operationId);
        if(op.subjectUid!==input.subjectUid||op.action!==input.action||!op.approverUids.includes(input.actorUid)
          ||current<op.createdAt||current>op.expiresAt)deny();
        let limitStart=current,limitCount=0;if(limitSnap.exists){const saved=limitRecord(limitSnap.data(),input.actorUid,'issue-recovery-capability');
          if(current<saved.resetAt){limitStart=saved.windowStartedAt;limitCount=saved.count;}}if(limitCount>=3)deny();
        let generation=1,prior=null;if(bindingSnap.exists){const storedBinding=binding(bindingSnap.data(),op);
          if(current<storedBinding.replacementAllowedAt)deny();const priorRef=db.collection('privilegedFactorRecoveryCapabilities').doc(storedBinding.currentCapabilityId);
          const priorSnap=await tx.get(priorRef);if(!priorSnap.exists)deny();prior=record(priorSnap.data(),op,storedBinding);
          if(['claimed','consumed'].includes(prior.state))deny();generation=storedBinding.generation+1;
          tx.update(priorRef,{state:'revoked',revokedAt:current,replacedByCapabilityId:candidateId});}
        const expiresAt=Math.min(op.expiresAt,current+300);if(expiresAt<=current)deny();
        const stored={schemaVersion:CAPABILITY_SCHEMA,capabilityId:candidateId,generation,operationId:op.operationId,
          requestFingerprint:op.operationId,subjectUid:op.subjectUid,action:op.action,pepperKeyId:active.keyId,
          verifier:digest(active.key,op,generation,candidateId,secret),issuedAt:current,expiresAt,state:'available',
          revokedAt:null,replacedByCapabilityId:null,consumedAt:null};tx.create(candidateRef,stored);
        const bound={schemaVersion:BINDING_SCHEMA,operationId:op.operationId,requestFingerprint:op.operationId,
          subjectUid:op.subjectUid,action:op.action,generation,currentCapabilityId:candidateId,updatedAt:current,
          replacementAllowedAt:current+REPLACEMENT_COOLDOWN_SECONDS};if(bindingSnap.exists)tx.set(bindingRef,bound);else tx.create(bindingRef,bound);
        const limitValue={schemaVersion:LIMIT_SCHEMA,subjectUid:input.actorUid,action:'issue-recovery-capability',
          windowStartedAt:limitStart,resetAt:limitStart+3600,count:limitCount+1,limit:3};
        if(limitSnap.exists)tx.set(limitRef,limitValue);else tx.create(limitRef,limitValue);
        return Object.freeze({generation,capability:`P9C1-${candidateId}-${secret}`});});}catch{deny();}},
    verifyCapability:async input=>{try{exact(input,['operationId','subjectUid','action','capability']);oid(input.operationId);uid(input.subjectUid);
      const parsed=parseHandle(input.capability),opRef=db.collection('privilegedFactorOperations').doc(input.operationId),
        bindingRef=db.collection('privilegedFactorRecoveryCapabilityBindings').doc(input.operationId),
        capabilityRef=db.collection('privilegedFactorRecoveryCapabilities').doc(parsed.capabilityId);
      const preliminary=await capabilityRef.get();if(!preliminary.exists)deny();const requestedKeyId=keyId(preliminary.data()?.pepperKeyId);
      const key=pepper(await pepperStore.getById(requestedKeyId));if(key.keyId!==requestedKeyId)deny();
      return await db.runTransaction(async tx=>{const [opSnap,bindingSnap,capSnap]=await Promise.all([tx.get(opRef),tx.get(bindingRef),tx.get(capabilityRef)]);
        const current=currentTime(now);
        if(!opSnap.exists||!bindingSnap.exists||!capSnap.exists)deny();const op=validatePrivilegedFactorRecoveryOperation(opSnap.data(),input.operationId);
        if(op.subjectUid!==input.subjectUid||op.action!==input.action)deny();const bound=binding(bindingSnap.data(),op),stored=record(capSnap.data(),op,bound);
        if(!['available','consumed'].includes(stored.state)||current<stored.issuedAt||current>stored.expiresAt||key.keyId!==stored.pepperKeyId
          ||!equal(stored.verifier,digest(key.key,op,stored.generation,stored.capabilityId,parsed.secret)))deny();
        return Object.freeze({generation:stored.generation,capability:Object.freeze({schemaVersion:'P9_RECOVERY_CAPABILITY_V1',
          capabilityId:stored.capabilityId,operationId:op.operationId,requestFingerprint:op.operationId,
          subjectUid:op.subjectUid,action:op.action,issuedAt:stored.issuedAt,expiresAt:stored.expiresAt,
          state:stored.state,consumedAt:stored.consumedAt})});});}catch{deny();}}
  });
}
module.exports={LIMIT_SCHEMA,BINDING_SCHEMA,CAPABILITY_SCHEMA,REPLACEMENT_COOLDOWN_SECONDS,
  createPrivilegedFactorRecoveryAccessStore};
