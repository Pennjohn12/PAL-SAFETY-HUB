// In-memory isolated handler source; never imports/evaluates SDKs, initializes
// an app, registers routes, writes an artifact or adopts dependency inputs.
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildUploadReceiptCandidate} from './package6-upload-receipt-candidate.mjs';
const fail=()=>{throw Error('P6_UPLOAD_FINALIZER_SOURCE_DRIFT');};
function between(source,start,end){const a=source.indexOf(start),b=source.indexOf(end,a+start.length);
  if(a<0||b<=a||source.indexOf(start,a+start.length)!==-1)return fail();return source.slice(a,b).trim();}
function once(source,before,after){if(source.split(before).length!==2)return fail();return source.replace(before,()=>after);}
const sha=value=>createHash('sha256').update(value).digest('hex');
export function buildUploadFinalizerSource(read=()=>buildUploadReceiptCandidate().source){
  const source=read();if(typeof source!=='string')return fail();
  const helpers=[['function text(','function hashToken('],['function hashToken(','function safeEqualHex('],
    ['function safeEqualHex(','function safeFileName('],['function fileSignatureMatches(','async function officeActor('],
    ['function vaultRef(','async function writeVaultAudit('],['function sha256StorageFile(','function recordCollection('],
    ['function accessState(','function publicView(']].map(([a,b])=>between(source,a,b));
  let route=between(source,'exports.finalizePublicIntakeUploadV2 =','exports.getSensitiveIntakeVaultV1 =');
  const start=route.indexOf('async request => {');if(start<0||!route.endsWith('});'))return fail();
  route='const execute='+route.slice(start,-3)+'};';
  route=once(route,'  const intakeId =','  gate();\n  const intakeId =');
  route=once(route,'  const file = admin.storage()','  gate();\n  const file = admin.storage()');
  route=once(route,'  const storedSize =','  gate();\n  const storedSize =');
  route=once(route,'  if (grant.path !==','  gate();\n  if (grant.path !==');
  route=once(route,'    await exactFile.setMetadata','    gate();\n    await exactFile.setMetadata');
  route=once(route,"    await authorizationRef.update({ scanPreparationError:","    gate();\n    await authorizationRef.update({ scanPreparationError:");
  route=once(route,"    console.error('initial-scan-queue-failed', { stage: text(error?.palScanQueueStage, 40),\n      code: text(error?.code, 80), name: text(error?.name, 80) });",'    // No raw provider errors or private payloads emitted by this handler.');
  const emitted=`'use strict';
const crypto=require('node:crypto');
const {normalizeObjectIdentity}=require('./sensitive-vault-policy');
const {createUploadCompletionReceipt,replayUploadCompletionReceipt}=require('./public-upload-receipt-candidate');
function createUploadFinalizerCandidate(options){
  const keys=['db','bucket','FieldValue','HttpsError','queueInitialScan','updateInitialScanRecord','readActivationMode','readProjectId'];
  if(!options||typeof options!=='object'||Array.isArray(options)||Reflect.ownKeys(options).length!==keys.length)throw Error('P6_UPLOAD_PORTS_DENIED');
  const ports={};for(const key of keys){const d=Object.getOwnPropertyDescriptor(options,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))throw Error('P6_UPLOAD_PORTS_DENIED');ports[key]=d.value;}
  const {HttpsError,FieldValue}=ports;
  if(['HttpsError','queueInitialScan','updateInitialScanRecord','readActivationMode','readProjectId'].some(k=>typeof ports[k]!=='function')||typeof ports.db?.collection!=='function'||typeof ports.db?.runTransaction!=='function'||typeof ports.bucket?.file!=='function'||typeof FieldValue?.serverTimestamp!=='function')throw Error('P6_UPLOAD_PORTS_DENIED');
  const gate=()=>{if(ports.readProjectId()!=='pal-safety-hub-staging'||ports.readActivationMode()!=='enabled')throw new HttpsError('failed-precondition','Protected upload is unavailable.');};
  const db={collection(name){gate();return ports.db.collection(name);},async runTransaction(callback){
    gate();const result=await ports.db.runTransaction(async transaction=>{gate();const value=await callback({
      async get(ref){gate();const snap=await transaction.get(ref);gate();return snap;},
      set(...args){gate();return transaction.set(...args);},update(...args){gate();return transaction.update(...args);}
    });gate();return value;});gate();return result;
  }};
  const admin={storage(){gate();return {bucket(){gate();return ports.bucket;}};}};
  const queueInitialScan=async(...args)=>{gate();const value=await ports.queueInitialScan(...args);gate();return value;};
  const updateInitialScanRecord=async(...args)=>{gate();const value=await ports.updateInitialScanRecord(...args);gate();return value;};
  const CLOSED_STATUSES=new Set(['Archived','Good To Work']);
  ${helpers.join('\n')}
  ${route}
  return Object.freeze({async finalize(request){try{gate();const value=await execute(request);gate();return value;}
    catch(error){if(error instanceof HttpsError)throw error;throw new HttpsError('unavailable','The protected upload remains unconfirmed.');}}});
}
module.exports={createUploadFinalizerCandidate};
`;
  new vm.Script(emitted); // syntax only, no evaluation/SDK resolution
  const files={'functions-public-intake/public-upload-finalizer-candidate.js':emitted};
  for(const name of ['sensitive-vault-policy.js','public-upload-receipt-candidate.js'])files['functions-public-intake/'+name]=fs.readFileSync(new URL('../functions-public-intake/'+name,import.meta.url),'utf8');
  return Object.freeze({source:emitted,files:Object.freeze(files),manifest:Object.freeze({entry:'functions-public-intake/public-upload-finalizer-candidate.js',factory:'createUploadFinalizerCandidate',
    state:'INACTIVE_INJECTED_HANDLER_NOT_SDK_PROVIDER_OR_RUNTIME_QUALIFIED',requiresReviewedSdkAdapter:true,executionReady:false,
    files:Object.freeze(Object.entries(files).map(([path,value])=>Object.freeze({path,bytes:Buffer.byteLength(value),sha256:sha(value)})))})});
}
