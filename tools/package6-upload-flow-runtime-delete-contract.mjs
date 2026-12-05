// SOURCE/REQUEST planning only. No File.delete call, SDK, transport, ownership
// admission or cleanup authority. This is NOT a retention/deletion policy.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {validateUploadFlowWritePaths,bindUploadFlowObjectObservation} from './package6-upload-flow-runtime-plan.mjs';
const ROOT='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/@google-cloud+storage@8.4.0/node_modules/@google-cloud/storage/build/cjs/src/';
const PINS=Object.freeze({
  'file.js':Object.freeze({bytes:157210,sha256:'5afe966ccbb32534b2251d4afb1f698313630ec10f32122c4cef227c1876543b'}),
  'nodejs-common/service-object.js':Object.freeze({bytes:12058,sha256:'6f2ceaabedc40fdb6a5ae35b0df5ad4c049c1d29a63ca62edfbcb32de28add55'})
});
const plans=new WeakSet(),deny=()=>{throw Error('P6_UPLOAD_DELETE_CONTRACT_DENIED');};
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return deny();
  return Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(value,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return [k,d.value];}));
}
function numericVersion(value){if(typeof value!=='string'||!/^[1-9][0-9]*$/.test(value)||value.length>40)return deny();const n=Number(value);if(!Number.isSafeInteger(n)||String(n)!==value)return deny();return n;}
export function inspectUploadOwnedDeleteSource(read=name=>fs.readFileSync(ROOT+name)){
  const texts={};for(const [name,pin]of Object.entries(PINS)){const bytes=read(name);if(!Buffer.isBuffer(bytes)||bytes.length!==pin.bytes||createHash('sha256').update(bytes).digest('hex')!==pin.sha256)return deny();texts[name]=bytes.toString();}
  for(const needle of ['Object.assign(requestQueryObject, options.preconditionOpts);','resp = await super.delete(options);','this.storage.retryOptions.autoRetry = this.instanceRetryValue;'])if(!texts['file.js'].includes(needle))return deny();
  for(const needle of ["method: 'DELETE'",'const ignoreNotFound = options.ignoreNotFound;','delete options.ignoreNotFound;','...options,','ServiceObject.prototype.request.call(this, reqOpts,',
    'reqOpts.interceptors_ = childInterceptors.concat(localInterceptors);','reqOpts.projectId = this.projectId;'])if(!texts['nodejs-common/service-object.js'].includes(needle))return deny();
  return Object.freeze({pins:PINS,optionsAreTopLevel:true,requiresGenerationAndMetageneration:true,requiresAutoRetryFalse:true,
    ignoreNotFoundRemovedBeforeRequest:true,requiresCallAndRequestChecks:true,
    responseAloneProvesAbsence:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false});
}
export function prepareUploadOwnedDeleteRequests(plan,observations){
  validateUploadFlowWritePaths(plan,[]);
  if(!Array.isArray(observations)||Object.getPrototypeOf(observations)!==Array.prototype||observations.length!==2)return deny();
  const requests=[];
  for(let i=0;i<2;i++){
    const d=Object.getOwnPropertyDescriptor(observations,String(i));if(!d||!Object.hasOwn(d,'value'))return deny();
    const row=exact(d.value,['bucket','path','generation','metageneration','size','contentType','sha256']);
    if(row.bucket!==plan.objects[i].bucket||row.path!==plan.objects[i].path)return deny();
    const {metageneration,...identity}=row;bindUploadFlowObjectObservation(plan,identity);
    const generation=numericVersion(row.generation),meta=numericVersion(metageneration);
    requests.push(Object.freeze({bucket:row.bucket,path:row.path,generation:row.generation,metageneration,
      callOptions:Object.freeze({ifGenerationMatch:generation,ifMetagenerationMatch:meta}),
      request:Object.freeze({method:'DELETE',uri:`b/${row.bucket}/o/${encodeURIComponent(row.path)}`,
        qs:Object.freeze({generation,ifGenerationMatch:generation,ifMetagenerationMatch:meta})})}));
  }
  // Names/versions/content declarations are NOT independent native readbacks,
  // create-if-absent witnesses, durable ownership or a whole-manifest gate.
  const result=Object.freeze({requests:Object.freeze(requests),requiresAutoRetryFalse:true,
    ownershipCredit:false,cleanupReady:false,executionReady:false});plans.add(result);return result;
}
export function checkUploadOwnedDeleteInvocation(candidate,index,observation){
  if(!plans.has(candidate)||![0,1].includes(index))return deny();
  const {options,retryAuto}=exact(observation,['options','retryAuto']);
  const call=exact(options,['ifGenerationMatch','ifMetagenerationMatch']);
  if(retryAuto!==false||!isDeepStrictEqual(call,candidate.requests[index].callOptions))return deny();
  // Future host MUST capture these original call options. SDK strips
  // ignoreNotFound, so the downstream request alone cannot establish this.
  return Object.freeze({callShapeMatched:true,ownershipCredit:false,cleanupReady:false,executionReady:false});
}
export function checkUploadOwnedDeleteRequest(candidate,index,observation){
  if(!plans.has(candidate)||![0,1].includes(index))return deny();
  const {method,uri,qs,retryAuto}=exact(observation,['method','uri','qs','retryAuto']);
  const query=exact(qs,['generation','ifGenerationMatch','ifMetagenerationMatch']);
  if(retryAuto!==false||!isDeepStrictEqual({method,uri,qs:query},candidate.requests[index].request))return deny();
  return Object.freeze({requestShapeMatched:true,ownershipCredit:false,cleanupReady:false,executionReady:false});
}
