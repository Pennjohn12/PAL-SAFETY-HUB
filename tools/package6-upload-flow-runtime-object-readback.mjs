// Independent CONTENT/VERSION comparison preparation, not native provenance or
// deletion authority. All observations/bytes come from injected future ports.
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {isDeepStrictEqual} from 'node:util';
import {validateUploadFlowObjectPlan,bindScopedUploadFlowObjectObservation,uploadFlowObjectPlanName} from './package6-document-flow-runtime-object-plan.mjs';
const require=createRequire(import.meta.url),{initialScanMetadata}=require('../functions-public-intake/initial-scan-policy.js');
const fail=()=>{throw Error('P6_UPLOAD_OBJECT_READBACK_DENIED');};
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return fail();
  return Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [key,d.value];}));
}
function version(value){if(typeof value!=='string'||! /^[1-9][0-9]*$/.test(value)||/[\r\n]/.test(value))return fail();return value;}
function metadataMatches(value,expected){if(!isDeepStrictEqual(exact(value,Object.keys(expected)),expected))return fail();}
function observed(plan,snapshot,bytes,index){
  const row=exact(snapshot,['bucket','path','generation','metageneration','size','contentType','cacheControl','metadata']);
  if(!Buffer.isBuffer(bytes)||bytes.length!==plan.expectedBytes.size)return fail();
  const captured=Buffer.from(bytes),sha256=createHash('sha256').update(captured).digest('hex');
  if(sha256!==plan.expectedBytes.sha256||row.cacheControl!=='private, no-store, max-age=0')return fail();
  version(row.generation);version(row.metageneration);
  if(row.bucket!==plan.objects[index].bucket||row.path!==plan.objects[index].path)return fail();
  bindScopedUploadFlowObjectObservation(plan,{bucket:row.bucket,path:row.path,generation:row.generation,size:row.size,contentType:row.contentType,sha256});
  return {row,sha256};
}
export function checkUploadFlowCopyReadback(plan,observations){
  validateUploadFlowObjectPlan(plan);
  const {receipt,source,destination,sourceBytes,destinationBytes}=exact(observations,['receipt','source','destination','sourceBytes','destinationBytes']);
  const record=exact(receipt,['version','request','sourceGeneration','sourceMetageneration','destination','ownershipCredit','cleanupReady']);
  if(record.version!==1||record.request!==1||record.ownershipCredit!==false||record.cleanupReady!==false)return fail();
  const before=observed(plan,source,sourceBytes,0),after=observed(plan,destination,destinationBytes,1);
  if(version(record.sourceGeneration)!==before.row.generation||version(record.sourceMetageneration)!==before.row.metageneration)return fail();
  const expectedDestination={bucket:after.row.bucket,name:after.row.path,generation:after.row.generation,metageneration:after.row.metageneration,
    size:String(after.row.size),contentType:after.row.contentType};
  if(!isDeepStrictEqual(exact(record.destination,Object.keys(expectedDestination)),expectedDestination))return fail();
  metadataMatches(before.row.metadata,{palUploadAuthorization:plan.request.authorizationId,palSecurityStatus:'quarantine',palSha256:before.sha256});
  metadataMatches(after.row.metadata,initialScanMetadata({authorizationId:plan.request.authorizationId,intakeId:plan.request.intakeId,
    folder:'payrollIdUploads',name:uploadFlowObjectPlanName(plan),originalIdentity:{path:before.row.path,generation:before.row.generation,
      size:before.row.size,contentType:before.row.contentType,sha256:before.sha256}}));
  // A forged receipt with matching observations still cannot confer ownership.
  // Real create-if-absent witness, absence-before-write, native association,
  // durable journal and independently closed transport/host remain mandatory.
  return Object.freeze({contentAndVersionsMatch:true,ownershipCredit:false,cleanupReady:false,executionReady:false});
}
