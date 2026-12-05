// Object-only adaptation. No SDK, object creation, IO, document-write or cleanup
// authority. Old five-document plans/validators are deliberately unchanged.
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {isDeepStrictEqual,types} from 'node:util';
import {requireDocumentFlowJourneyPlan,documentFlowGrantPaths} from './package6-document-flow-runtime-plan.mjs';
import {validateUploadFlowWritePaths,bindUploadFlowObjectObservation} from './package6-upload-flow-runtime-plan.mjs';
const require=createRequire(import.meta.url);
const {initialScanPath}=require('../functions-public-intake/initial-scan-policy.js');
const {normalizeObjectIdentity}=require('../functions-public-intake/sensitive-vault-policy.js');
const plans=new WeakSet(),deny=()=>{throw Error('P6_DOCUMENT_OBJECT_PLAN_DENIED');};
function exact(value,keys){
  if(!value||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value))
    ||Reflect.ownKeys(value).length!==keys.length)return deny();
  return Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return [key,d.value];}));
}
export function prepareDocumentFlowObjectPlan(input){
  const {journeyPlan,authorizationId}=exact(input,['journeyPlan','authorizationId']);requireDocumentFlowJourneyPlan(journeyPlan);
  if(typeof authorizationId!=='string'||!/^[A-Za-z0-9_-]{8,180}$/.test(authorizationId))return deny();
  const grant=documentFlowGrantPaths(journeyPlan,authorizationId),bytes='%PDF-test';
  if(journeyPlan.file.name!=='synthetic-document.pdf'||journeyPlan.file.contentType!=='application/pdf'
    ||journeyPlan.file.size!==Buffer.byteLength(bytes)||journeyPlan.file.sha256!==createHash('sha256').update(bytes).digest('hex'))return deny();
  const plan=Object.freeze({version:1,scope:'CURRENT_DOCUMENT_TWO_OBJECT_PREPARATION',owner:journeyPlan.owner,
    project:journeyPlan.project,bundleSha256:journeyPlan.bundleSha256,name:journeyPlan.file.name,
    request:Object.freeze({authorizationId,intakeId:journeyPlan.intakeId,name:journeyPlan.file.name}),
    objects:Object.freeze([Object.freeze({bucket:journeyPlan.sourceBucket,path:grant.sourcePath}),
      Object.freeze({bucket:journeyPlan.scanBucket,path:initialScanPath(authorizationId,journeyPlan.file.name)})]),
    maxObjectPaths:2,expectedBytes:Object.freeze({utf8:bytes,size:journeyPlan.file.size,contentType:journeyPlan.file.contentType,sha256:journeyPlan.file.sha256}),
    executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false,
    missing:Object.freeze(['NATIVE_RESUMABLE_PUT_CREATION_AND_OBJECT_RESPONSE_ASSOCIATION','DURABLE_OBJECT_EVENT_ADMISSION_AND_FSYNC',
      'NATIVE_OBJECT_METHOD_TRANSPORT_AND_READBACK_CLOSURE','WHOLE_MANIFEST_OWNERSHIP_AND_SEPARATELY_APPROVED_CLEANUP'])});
  plans.add(plan);return plan;
}
export function validateUploadFlowObjectPlan(plan){
  if(plans.has(plan))return;
  // This validates legacy objects through their unchanged private brand. It
  // never registers a current plan in the old document scope or adds paths.
  validateUploadFlowWritePaths(plan,[]);
}
export const isCurrentDocumentObjectPlan=plan=>plans.has(plan);
export function uploadFlowObjectPlanName(plan){validateUploadFlowObjectPlan(plan);return plans.has(plan)?plan.name:'synthetic.pdf';}
export function bindScopedUploadFlowObjectObservation(plan,input){
  if(!plans.has(plan))return bindUploadFlowObjectObservation(plan,input);
  const row=exact(input,['bucket','path','generation','size','contentType','sha256']);
  if(!plan.objects.some(object=>object.bucket===row.bucket&&object.path===row.path))return deny();
  // The production identity policy accepts ORIGINAL quarantine paths only;
  // scan-copy paths remain separate and may never masquerade as vault paths.
  const identity=normalizeObjectIdentity({path:plan.objects[0].path,generation:row.generation,size:row.size,contentType:row.contentType,sha256:row.sha256});
  if(!isDeepStrictEqual(identity,{path:plan.objects[0].path,generation:row.generation,size:row.size,contentType:row.contentType,sha256:row.sha256})
    ||row.size!==plan.expectedBytes.size||row.contentType!==plan.expectedBytes.contentType||row.sha256!==plan.expectedBytes.sha256)return deny();
  const generation=Number(row.generation);
  if(!Number.isSafeInteger(generation)||generation<=0||String(generation)!==row.generation)return deny();
  return Object.freeze({object:Object.freeze({...row}),ownershipCredit:false});
}
