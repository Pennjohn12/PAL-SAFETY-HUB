// Source/model preparation ONLY. No SDK import, observer installation or IO.
// Observations below are explicit projections, NOT raw multipart/HTTP validators.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {validateUploadFlowWritePaths} from './package6-upload-flow-runtime-plan.mjs';
import {validateUploadFlowObjectPlan,bindScopedUploadFlowObjectObservation} from './package6-document-flow-runtime-object-plan.mjs';
const ROOT='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/@google-cloud+storage@8.4.0/node_modules/@google-cloud/storage/build/cjs/src/';
const PINS=Object.freeze({
  'file.js':{bytes:157210,sha256:'5afe966ccbb32534b2251d4afb1f698313630ec10f32122c4cef227c1876543b'},
  'nodejs-common/util.js':{bytes:32911,sha256:'9d0a967f1676731e0b3d1b9c0affb2307256b3aac1f206d8e2cc846b30e5bc94'},
  'nodejs-common/service-object.js':{bytes:12058,sha256:'6f2ceaabedc40fdb6a5ae35b0df5ad4c049c1d29a63ca62edfbcb32de28add55'}
});
for(const pin of Object.values(PINS))Object.freeze(pin);
const fail=()=>{throw Error('P6_UPLOAD_MUTATION_OBSERVATION_DENIED');};
const sha=b=>createHash('sha256').update(b).digest('hex');
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return fail();
  return Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [key,d.value];}));
}
const same=(value,expected)=>{if(!isDeepStrictEqual(exact(value,Object.keys(expected)),expected))return fail();};
const version=value=>{if(typeof value!=='string'||value.length>40||! /^[1-9][0-9]*$/.test(value)||/[\r\n]/.test(value))return fail();return value;};
export function inspectUploadMutationSeams(read=name=>fs.readFileSync(ROOT+name)){
  const texts={};for(const [name,pin]of Object.entries(PINS)){
    const raw=read(name);if(!Buffer.isBuffer(raw)||raw.length!==pin.bytes||sha(raw)!==pin.sha256)return fail();texts[name]=raw.toString('utf8');
  }
  for(const [name,needle]of [['file.js',".on('finish', () => resolve())"],['file.js','resp = await super.setMetadata(metadata, options);'],
    ['nodejs-common/util.js',"uploadType: 'multipart'"],['nodejs-common/service-object.js','ServiceObject.prototype.request.call(this, reqOpts, (err, body, res) => {']]){
    if(!texts[name].includes(needle))return fail();
  }
  return Object.freeze({pins:PINS,saveResolutionHasCreationReceipt:false,simpleUploadUsesMultipartAndAuthenticationCallback:true,
    metadataBypassesInstanceFileRequestOverride:true,metadataRequiresParentRequestObservation:true,
    executionReady:false,ownershipCredit:false,cleanupReady:false});
}
function resource(plan,value,expectedMetadata){
  const row=exact(value,['bucket','name','generation','metageneration','size','contentType','cacheControl','metadata']);
  version(row.generation);version(row.metageneration);
  if(row.bucket!==plan.objects[0].bucket||row.name!==plan.objects[0].path||row.size!==String(plan.expectedBytes.size)
    ||row.contentType!==plan.expectedBytes.contentType||row.cacheControl!=='private, no-store, max-age=0')return fail();
  same(row.metadata,expectedMetadata);
  bindScopedUploadFlowObjectObservation(plan,{bucket:row.bucket,path:row.name,generation:row.generation,size:Number(row.size),
    contentType:row.contentType,sha256:plan.expectedBytes.sha256});
  return {bucket:row.bucket,name:row.name,generation:row.generation,metageneration:row.metageneration};
}
export function checkUploadFlowObjectMutationRequest(plan,observation){
  validateUploadFlowObjectPlan(plan);
  const {kind,before,request}=exact(observation,['kind','before','request']);
  if(kind==='create')validateUploadFlowWritePaths(plan,[]);
  else if(kind!=='metadata')return fail();
  const initial={palUploadAuthorization:plan.request.authorizationId,palSecurityStatus:'quarantine'};
  const final={...initial,palSha256:plan.expectedBytes.sha256};
  let previous=null;
  if(kind==='create'){
    if(before!==null)return fail(); // Declared expectation, NOT independent absence proof.
    const row=exact(request,['method','uri','qs','metadata']);
    if(row.method!=='POST'||row.uri!==`https://storage.googleapis.com/upload/storage/v1/b/${plan.objects[0].bucket}/o`)return fail();
    same(row.qs,{uploadType:'multipart',name:plan.objects[0].path,ifGenerationMatch:0});
    const metadata=exact(row.metadata,['contentType','cacheControl','metadata']);
    if(metadata.contentType!==plan.expectedBytes.contentType||metadata.cacheControl!=='private, no-store, max-age=0')return fail();
    same(metadata.metadata,initial);
  }else if(kind==='metadata'){
    previous=resource(plan,before,initial);
    const row=exact(request,['method','uri','qs','json']);
    // Bucket.request seam AFTER ServiceObject.request_ assembled the path.
    if(row.method!=='PATCH'||row.uri!==`o/${encodeURIComponent(plan.objects[0].path)}`)return fail();
    same(row.qs,{generation:Number(previous.generation)});
    const body=exact(row.json,['cacheControl','metadata']);
    if(body.cacheControl!=='private, no-store, max-age=0')return fail();same(body.metadata,final);
  }else return fail();
  return Object.freeze({kind,sourceGeneration:previous?.generation??null,previousMetageneration:previous?.metageneration??null,
    conditionalCreateObserved:kind==='create',conditionalMetadataObserved:false,executionReady:false,ownershipCredit:false,cleanupReady:false});
}
export function checkUploadFlowObjectMutation(plan,observation){
  const {kind,before,request,response}=exact(observation,['kind','before','request','response']);
  const planned=checkUploadFlowObjectMutationRequest(plan,{kind,before,request});
  const metadata={palUploadAuthorization:plan.request.authorizationId,palSecurityStatus:'quarantine'};
  if(kind==='metadata')metadata.palSha256=plan.expectedBytes.sha256;
  const current=resource(plan,response,metadata);
  if(kind==='metadata'&&(current.generation!==planned.sourceGeneration
    ||BigInt(current.metageneration)<=BigInt(planned.previousMetageneration)))return fail();
  // A matching projected response does not prove native association, byte
  // creation, absence, atomic metadata conditions, transport closure or cleanup.
  return Object.freeze({kind,sourceGeneration:current.generation,previousMetageneration:planned.previousMetageneration,
    metageneration:current.metageneration,conditionalCreateObserved:kind==='create',conditionalMetadataObserved:false,
    executionReady:false,ownershipCredit:false,cleanupReady:false});
}
