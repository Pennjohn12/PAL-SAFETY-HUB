// Inactive source only. Preserves frozen configured entry and native-qualified host.
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildVaultAuthCandidate} from './package6-vault-auth-candidate.mjs';
const deny=()=>{throw Error('P6_UPLOAD_INITIATION_SOURCE_DENIED');};
const once=(s,a,b)=>{if(s.split(a).length!==2)return deny();return s.replace(a,()=>b);};
function section(s,a,b){const at=s.indexOf(a),end=s.indexOf(b,at+a.length);if(at<0||end<=at||s.indexOf(a,at+a.length)!==-1)return deny();return s.slice(at,end).trim();}
export function buildUploadInitiationSource(){
  const base=buildVaultAuthCandidate(),source=base.source;
  const constants=section(source,'const CLOSED_STATUSES =','const VAULT_SERVICE_ACCOUNT =');
  const helpers=[section(source,'function text(','function fileSignatureMatches('),section(source,'function accessState(','function publicView(')].join('\n').replaceAll('Date.now()','trustedNow()');
  let route=section(source,'exports.createPublicIntakeUploadV2 =','exports.finalizePublicIntakeUploadV2 =');
  const start=route.indexOf('async request => {');if(start<0||!route.endsWith('});'))return deny();route='const execute='+route.slice(start,-3)+'};';
  route=once(route,'const now = Date.now();','const now = trustedNow();');
  // The issuer owns a NEW grant, never an overwrite of a collided allocation.
  route=once(route,'    transaction.set(authorizationRef, {','    transaction.create(authorizationRef, {');
  route=once(route,"    const existing = [...(Array.isArray(row.certFiles) ? row.certFiles : []), ...(Array.isArray(row.payrollIdFiles) ? row.payrollIdFiles : [])];",
    "    const privateSnap = await transaction.get(db.collection('sensitiveIntakeVaults').doc(spec.intakeId));\n    const privateRow = privateSnap.exists ? (privateSnap.data() || {}) : {};\n    requireActive(row, spec.token);\n    const existing = [...(Array.isArray(row.certFiles) ? row.certFiles : []), ...(Array.isArray(row.payrollIdFiles) ? row.payrollIdFiles : []), ...(Array.isArray(privateRow.payrollIdFiles) ? privateRow.payrollIdFiles : [])];");
  route=once(route,'    const existingBytes = existing.reduce((sum, item) => sum + Math.max(0, Number(item?.size || 0)), 0);',
    "    const existingBytes = existing.reduce((sum,item)=>{const size=Number(item?.size || 0);if(!Number.isSafeInteger(size)||size<0)throw new HttpsError('failed-precondition','Secure packet quota is unavailable.');return sum+size;},0);");
  const signStart=route.indexOf('  let uploadUrl;'),signEnd=route.indexOf('  return { authorizationId:',signStart);if(signStart<0||signEnd<=signStart)return deny();
  // Never use the frozen entry's emulator:// shortcut in this new candidate.
  route=route.slice(0,signStart)+`  let uploadUrl;
  const checkGrant = async transaction => {
    const [currentIntake,currentAuthorization] = await Promise.all([transaction.get(intakeRef),transaction.get(authorizationRef)]);
    if (!currentIntake.exists || !currentAuthorization.exists) throw new HttpsError('permission-denied','The upload remains unconfirmed.');
    requireActive(currentIntake.data() || {},spec.token);
    if(spec.folder==='payrollIdUploads' && currentIntake.data()?.existingEmployeePayrollDocsOnFile===true)throw new HttpsError('failed-precondition','PAL Office already verified payroll documents for this packet.');
    const grant=currentAuthorization.data() || {};
    if (grant.version!==2 || grant.intakeId!==spec.intakeId || grant.path!==path || grant.folder!==spec.folder || grant.state!=='issued' || grant.usedAt!==null
      || grant.name!==spec.name || grant.label!==spec.label || grant.contentType!==spec.contentType || grant.size!==spec.size || grant.securityStatus!=='quarantine'
      || grant.expiresAt?.toMillis?.()!==expiresAt.toMillis() || grant.expiresAt.toMillis()<=trustedNow()
      || !safeEqualHex(text(grant.grantTokenHash,64),hashToken(grantToken))) throw new HttpsError('permission-denied','The upload remains unconfirmed.');
  };
  await db.runTransaction(checkGrant);
  try {
    gate();
    [uploadUrl]=await p.bucket.file(path).createResumableUpload({metadata:{contentType:spec.contentType,
      cacheControl:'private, no-store, max-age=0',contentDisposition:\`attachment; filename="\${spec.name}"\`,
      metadata:{palUploadAuthorization:authorizationRef.id,palSecurityStatus:'quarantine'}},origin:'*',preconditionOpts:{ifGenerationMatch:0}});
    gate();
    if(typeof uploadUrl!=='string'||!uploadUrl)throw Error();
  } catch (_) {
    // Conditional owned-state marking only; no record deletion or session retry.
    await db.runTransaction(async transaction=>{await checkGrant(transaction);transaction.update(authorizationRef,{state:'failed',failedAt:FieldValue.serverTimestamp()});}).catch(()=>{});
    throw new HttpsError('unavailable','The secure upload start remains unconfirmed. Check packet status before trying again.');
  }
  await db.runTransaction(checkGrant);
`+route.slice(signEnd);
  const emitted=`'use strict';
const crypto=require('node:crypto');
function createUploadInitiationCandidate(options){
  const keys=['db','bucket','FieldValue','Timestamp','HttpsError','readProjectId','readActivationMode','now','expectedBucket'],p={};
  if(!options||Object.getPrototypeOf(options)!==Object.prototype||Reflect.ownKeys(options).length!==keys.length)throw Error('P6_UPLOAD_INITIATION_PORTS_DENIED');
  for(const key of keys){const d=Object.getOwnPropertyDescriptor(options,key);if(!d||!Object.hasOwn(d,'value'))throw Error('P6_UPLOAD_INITIATION_PORTS_DENIED');p[key]=d.value;}
  if(['HttpsError','readProjectId','readActivationMode','now'].some(k=>typeof p[k]!=='function')||typeof p.db?.collection!=='function'||typeof p.db?.runTransaction!=='function'
    ||typeof p.bucket?.file!=='function'||typeof p.FieldValue?.serverTimestamp!=='function'||typeof p.Timestamp?.fromMillis!=='function')throw Error('P6_UPLOAD_INITIATION_PORTS_DENIED');
  const {HttpsError,FieldValue,Timestamp}=p;
  const gate=()=>{if(p.readProjectId()!=='pal-safety-hub-staging'||p.readActivationMode()!=='enabled'||typeof p.expectedBucket!=='string'||!p.expectedBucket||p.bucket.name!==p.expectedBucket)throw new HttpsError('failed-precondition','Secure upload is unavailable.');};
  const trustedNow=()=>{const value=p.now();if(!Number.isSafeInteger(value)||value<0)throw Error('P6_UPLOAD_TIME_DENIED');return value;};
  const db={collection(name){gate();if(!['newHireIntakes','sensitiveIntakeVaults','publicIntakeUploadAuthorizations'].includes(name))throw Error('P6_UPLOAD_COLLECTION_DENIED');return p.db.collection(name);},
    async runTransaction(callback){gate();const result=await p.db.runTransaction(async tx=>{gate();const result=await callback({async get(ref){gate();const value=await tx.get(ref);gate();return value;},create(...args){gate();return tx.create(...args);},set(...args){gate();return tx.set(...args);},update(...args){gate();return tx.update(...args);}});gate();return result;});gate();return result;}};
  ${constants}
  ${helpers}
  ${route}
  return Object.freeze({async createPublicIntakeUploadV2(request){gate();try{const result=await execute(request);gate();return result;}catch(error){if(error instanceof HttpsError)throw error;throw new HttpsError('unavailable','The secure upload start remains unconfirmed. Check packet status before trying again.');}}});
}
module.exports={createUploadInitiationCandidate};
`;
  new vm.Script(emitted);
  return Object.freeze({source:emitted,manifest:Object.freeze({entry:'functions-public-intake/public-upload-initiation-candidate.js',factory:'createUploadInitiationCandidate',baseSha256:base.baseSha256,
    bytes:Buffer.byteLength(emitted),sha256:createHash('sha256').update(emitted).digest('hex'),executionReady:false,state:'INACTIVE_SOURCE_ONLY_NO_NATIVE_OR_STORAGE_CREDIT',
    resourcePolicy:{region:'us-central1',cors:true,timeoutSeconds:60,memory:'256MiB',maxInstances:20}})});
}
