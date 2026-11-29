// Pure observation checks only; no SDK, request dispatch or cleanup. Grounded
// in retained storage8.4.0 file.js157210B/SHA5afe966ccbb32534b2251d4afb1f698313630ec10f32122c4cef227c1876543b:
// copy810-940 uses sourceGeneration and ifGenerationMatch in qs; a rewriteToken
// recursively calls copy with reduced options. This fixture must STOP instead
// of silently accepting that continuation. This is not native interception.
import {createRequire} from 'node:module';
import {isDeepStrictEqual} from 'node:util';
import {validateUploadFlowObjectPlan,bindScopedUploadFlowObjectObservation,uploadFlowObjectPlanName} from './package6-document-flow-runtime-object-plan.mjs';
const require=createRequire(import.meta.url);
const {initialScanMetadata}=require('../functions-public-intake/initial-scan-policy.js');
const fail=()=>{throw Error('P6_UPLOAD_COPY_OBSERVATION_DENIED');};
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return fail();
  return Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [key,d.value];}));
}
function sameObserved(actual,expected){
  const row=exact(actual,Object.keys(expected));
  if(!isDeepStrictEqual(row,expected))return fail();
}
function sourceIdentity(plan,source){
  const row=exact(source,['bucket','path','generation','metageneration','size','contentType','sha256']);
  const {metageneration,...identity}=row;bindScopedUploadFlowObjectObservation(plan,identity);
  if(row.bucket!==plan.objects[0].bucket||row.path!==plan.objects[0].path||typeof metageneration!=='string'
    ||! /^[1-9][0-9]*$/.test(metageneration)||/[\r\n]/.test(metageneration))return fail();
  return row;
}
export function checkUploadFlowRewriteRequest(plan,observation){
  validateUploadFlowObjectPlan(plan);
  const {source,request}=exact(observation,['source','request']),original=sourceIdentity(plan,source);
  const row=exact(request,['method','uri','qs','json','headers']);
  const destination=plan.objects[1];
  if(row.method!=='POST'||row.uri!==`/o/${encodeURIComponent(original.path)}/rewriteTo/b/${destination.bucket}/o/${encodeURIComponent(destination.path)}`)return fail();
  // The literal ifSourceGenerationMatch supplied by the queue is not forwarded
  // by this pinned SDK copy branch. Its generation-bound File supplies this qs.
  sameObserved(row.qs,{sourceGeneration:Number(original.generation),ifGenerationMatch:0});
  sameObserved(row.headers,{}); // This seam precedes provider auth; never log it.
  const body=exact(row.json,['contentType','cacheControl','metadata']);
  if(body.contentType!==original.contentType||body.cacheControl!=='private, no-store, max-age=0')return fail();
  const expected=initialScanMetadata({authorizationId:plan.request.authorizationId,intakeId:plan.request.intakeId,
    folder:'payrollIdUploads',name:uploadFlowObjectPlanName(plan),originalIdentity:{path:original.path,generation:original.generation,
      size:original.size,contentType:original.contentType,sha256:original.sha256}});
  sameObserved(body.metadata,expected);
  return Object.freeze({requestShapeMatched:true,ownershipCredit:false,cleanupReady:false});
}
export function checkUploadFlowRewriteCompletion(plan,observation){
  validateUploadFlowObjectPlan(plan);
  // This is a proposed fixed observation projection, NOT a raw SDK envelope
  // validator. The future interceptor must independently verify raw completion
  // and absence of a continuation token BEFORE producing it. That interceptor
  // is not implemented/qualified. Never derive it from File#save (void), a copy
  // target handle or unassociated readback, or strip a raw rewriteToken to pass.
  const {response}=exact(observation,['response']);
  const row=exact(response,['kind','done','objectSize','totalBytesRewritten','resource']);
  if(row.kind!=='storage#rewriteResponse'||row.done!==true||row.objectSize!==String(plan.expectedBytes.size)
    ||row.totalBytesRewritten!==String(plan.expectedBytes.size))return fail();
  const resource=exact(row.resource,['bucket','name','generation','metageneration','size','contentType']);
  const destination=plan.objects[1];
  if(resource.bucket!==destination.bucket||resource.name!==destination.path||resource.size!==String(plan.expectedBytes.size)
    ||resource.contentType!==plan.expectedBytes.contentType)return fail();
  for(const key of ['generation','metageneration'])if(typeof resource[key]!=='string'||! /^[1-9][0-9]*$/.test(resource[key])||/[\r\n]/.test(resource[key]))return fail();
  // Shape only: caller must independently bind request/response association,
  // generation AND metageneration, exact bytes/custom metadata and provenance.
  // No response alone proves creation, source ownership or safe deletion.
  return Object.freeze({completionShapeMatched:true,ownershipCredit:false,cleanupReady:false});
}
