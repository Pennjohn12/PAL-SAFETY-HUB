// SOURCE-ONLY fixture planning. No SDK, runtime host, network, object creation,
// journal, ownership witness or cleanup authority. Does not change qualified bytes.
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {isDeepStrictEqual} from 'node:util';
import {buildUploadScanQueueSource} from './package6-upload-scan-queue-source.mjs';
const require=createRequire(import.meta.url);
const {initialScanPath}=require('../functions-public-intake/initial-scan-policy.js');
const {normalizeObjectIdentity}=require('../functions-public-intake/sensitive-vault-policy.js');
const PROJECT='pal-safety-hub-staging';
const SOURCE_BUCKET='pal-p6-synthetic-upload-source',SCAN_BUCKET='pal-p6-synthetic-upload-scan';
const BUNDLE='70ffd9b352863995f959f8cf1dd66946ae0ed76fcb0efa9cfe71b768e3207726';
const plans=new WeakSet(),sha=value=>createHash('sha256').update(value).digest('hex');
const fail=()=>{throw Error('P6_UPLOAD_FLOW_PLAN_DENIED');};
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return fail();
  return Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [key,d.value];}));
}
function freeze(value){if(value&&typeof value==='object'){for(const child of Object.values(value))freeze(child);Object.freeze(value);}return value;}
function timestamp(Timestamp,millis){
  const value=Timestamp.fromDate(new Date(millis)),seconds=Math.floor(millis/1000);
  if(!value||Object.getPrototypeOf(value)!==Timestamp.prototype||value.seconds!==seconds
    ||value.nanoseconds!==(millis-seconds*1000)*1000000)return fail();return value;
}
export function prepareUploadFlowRuntimePlan(options){
  const {owner,nowMillis,Timestamp}=exact(options,['owner','nowMillis','Timestamp']);
  if(typeof owner!=='string'||!/^p6upload-[a-f0-9]{32}$/.test(owner)||/[\r\n]/.test(owner)
    ||!Number.isSafeInteger(nowMillis)||nowMillis<0||nowMillis>253402300739000
    ||typeof Timestamp!=='function'||!Timestamp.prototype||typeof Timestamp.fromDate!=='function')return fail();
  const bundle=buildUploadScanQueueSource();if(sha(JSON.stringify(bundle))!==BUNDLE)return fail();
  const intakeId=owner,authorizationId=owner+'-grant',name='synthetic.pdf',folder='payrollIdUploads';
  const sourcePath=`quarantine/newHireIntakes/${intakeId}/${folder}/${authorizationId}.pdf`;
  const scanPath=initialScanPath(authorizationId,name),bytes=Buffer.from('%PDF-test');
  const expiresAt=timestamp(Timestamp,nowMillis+60000);
  const request={intakeId,authorizationId,token:sha(owner+'-capability'),grantToken:sha(owner+'-grant-secret'),
    notes:'Synthetic private identity note',expirationDate:''};
  const intakePath='newHireIntakes/'+intakeId,grantPath='publicIntakeUploadAuthorizations/'+authorizationId;
  const vaultPath='sensitiveIntakeVaults/'+intakeId,headPath='sensitiveVaultAuditState/head';
  const plan=freeze({version:1,owner,project:PROJECT,bundleSha256:BUNDLE,
    // The production candidate checks this real project string. It is NOT a
    // demo alias, permission for Staging access, or proof of emulator routing.
    projectIdentity:'CANDIDATE_STAGING_STRING_NOT_RUNTIME_ROUTE_AUTHORIZATION',
    request,seeds:[{path:intakePath,data:{fixtureOwner:owner,publicAccess:{tokenHash:sha(request.token),expiresAt}}},
      {path:grantPath,data:{fixtureOwner:owner,intakeId,state:'issued',folder,path:sourcePath,name,label:'Social Security Card',
        size:bytes.length,contentType:'application/pdf',grantTokenHash:sha(request.grantToken),expiresAt}}],
    fixedPaths:[intakePath,grantPath,vaultPath,headPath],maxWrittenAuditPaths:1,maxDocumentPaths:5,
    expectedFinalDocumentCount:5,
    objects:[{bucket:SOURCE_BUCKET,path:sourcePath},{bucket:SCAN_BUCKET,path:scanPath}],maxObjectPaths:2,
    expectedBytes:{utf8:'%PDF-test',size:bytes.length,contentType:'application/pdf',sha256:sha(bytes)},
    absentBeforeSeed:[intakePath,grantPath,vaultPath,headPath],
    executionReady:false,ownershipQualified:false,cleanupReady:false,
    missingContracts:['EXACT_LOCAL_RUNTIME_HOST_AND_GUARDED_DEPENDENCIES',
      'DURABLE_PREWRITE_DOCUMENT_AND_OBJECT_JOURNAL',
      'NATIVE_COMMIT_REQUEST_RESPONSE_AND_TRANSFORM_WITNESS',
      'OBJECT_CREATE_COPY_GENERATION_METAGENERATION_AND_CONTENT_WITNESS',
      'FULL_MANIFEST_VERSION_CHECKED_CLEANUP_AND_INDEPENDENT_SHUTDOWN'],
    acceptance:'SYNTHETIC_FINALIZATION_QUEUE_SCAN_ONLY_NOT_RELEASE_AUTH_HTTP_BROWSER_OR_REAL_CLAMAV'});
  plans.add(plan);return plan;
}
function requirePlan(plan){if(!plans.has(plan))return fail();}
// Merely constructing a new UUID reference on terminal replay does not consume
// admission. Only an independently witnessed WRITTEN event may fill this slot.
// This function scopes a proposed path list, never admits a commit or deletion.
export function uploadFlowDocumentPaths(plan,auditPath){
  requirePlan(plan);
  if(typeof auditPath!=='string'||!/^sensitiveVaultAuditEvents\/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(auditPath)||/[\r\n]/.test(auditPath))return fail();
  return Object.freeze([...plan.fixedPaths,auditPath]);
}
export function validateUploadFlowWritePaths(plan,paths,writtenAuditPath=null){
  requirePlan(plan);if(!Array.isArray(paths)||paths.length>3||new Set(paths).size!==paths.length)return fail();
  const allowed=writtenAuditPath===null?plan.fixedPaths:uploadFlowDocumentPaths(plan,writtenAuditPath);
  if(paths.some(value=>!allowed.includes(value)))return fail();
  // Empty transaction replay supplies no new ownership credit, as in the
  // qualified payroll witness contract; it is not a creation acceptance result.
  return Object.freeze({writing:paths.length>0,writeCount:paths.length,ownershipCredit:false});
}
export function createUploadFlowQualificationJournal(plan,ports){
  requirePlan(plan);const {create,append}=exact(ports,['create','append']);
  if(typeof create!=='function'||typeof append!=='function')return fail();
  // Mirrors the reviewed payroll-review journal's synchronous true contract.
  // A future host must supply create-new/fsync ports. These injected returns
  // cannot establish filesystem durability or native record ownership here.
  const header={version:1,scope:'P6_UPLOAD_FLOW_PLANNED_ONLY',owner:plan.owner,project:plan.project,
    bundleSha256:plan.bundleSha256,fixedPaths:plan.fixedPaths,seedPaths:plan.seeds.map(seed=>seed.path),
    objects:plan.objects,expectedObjectSha256:plan.expectedBytes.sha256,
    maxWrittenAuditPaths:plan.maxWrittenAuditPaths,maxDocumentPaths:plan.maxDocumentPaths,maxObjectPaths:plan.maxObjectPaths};
  try{if(create(JSON.stringify(header)+'\n')!==true)return fail();}catch{return fail();}
  let auditPath=null,busy=false,poisoned=false;
  return Object.freeze({reserveAuditWrite(path){
    if(poisoned)return fail();
    if(busy){poisoned=true;return fail();}
    uploadFlowDocumentPaths(plan,path);
    if(auditPath===path)return false; // Already planned; never new ownership.
    if(auditPath!==null)return fail();
    busy=true;
    try{
      if(append(JSON.stringify({version:1,kind:'PLANNED_AUDIT_WRITE',path})+'\n')!==true||poisoned)return fail();
      auditPath=path;return true;
    }catch{poisoned=true;return fail();}finally{busy=false;}
  }});
}
// Observation shape/content binding only. The future native writer must still
// prove creation/version/provenance independently, before cleanup can be ready.
export function bindUploadFlowObjectObservation(plan,observation){
  requirePlan(plan);const row=exact(observation,['bucket','path','generation','size','contentType','sha256']);
  if(!plan.objects.some(object=>object.bucket===row.bucket&&object.path===row.path))return fail();
  // The existing vault identity schema intentionally accepts ONLY quarantine
  // paths. A scan-copy reference must never masquerade as a vault identity.
  // Reuse its scalar validation against the known ORIGINAL path, and keep the
  // copy's separately bounded bucket/path outside that production identity.
  const originalPath=plan.objects[0].path;
  const identity=normalizeObjectIdentity({path:originalPath,generation:row.generation,size:row.size,contentType:row.contentType,sha256:row.sha256});
  if(!isDeepStrictEqual(identity,{path:originalPath,generation:row.generation,size:row.size,contentType:row.contentType,sha256:row.sha256})
    ||row.size!==plan.expectedBytes.size||row.contentType!==plan.expectedBytes.contentType||row.sha256!==plan.expectedBytes.sha256)return fail();
  // Current copy code converts its generation precondition to Number. Restrict
  // THIS fixture to exact representable positive generations; never round or
  // broaden the production policy to fit an unqualified test.
  const generation=Number(row.generation);
  if(!Number.isSafeInteger(generation)||generation<=0||String(generation)!==row.generation)return fail();
  return Object.freeze({object:Object.freeze({...row}),ownershipCredit:false});
}
// The old payroll ledger replaces a set() baseline and has no delete-sentinel
// resolver. Upload's set(...,{merge:true}) must preserve private notes, and its
// queue-error sentinel removes a field. This is a narrow EXPECTATION planner
// for those observed top-level writes, not a replacement Firestore emulator.
// Native request/results, timestamp transforms and versions still need binding.
export function planUploadFlowExpectedRecord(change,ports){
  const {previous,kind,value,merge}=exact(change,['previous','kind','value','merge']);
  const {isDelete,isServerTimestamp,isTimestamp}=exact(ports,['isDelete','isServerTimestamp','isTimestamp']);
  if([isDelete,isServerTimestamp,isTimestamp].some(fn=>typeof fn!=='function')
    ||!['create','set','update'].includes(kind)||typeof merge!=='boolean'
    ||(merge&&kind!=='set')||!value||Object.getPrototypeOf(value)!==Object.prototype
    ||(previous!==null&&(!previous||Object.getPrototypeOf(previous)!==Object.prototype))
    ||(kind==='create'&&previous!==null)||(kind==='update'&&previous===null))return fail();
  const patch={};
  for(const key of Reflect.ownKeys(value)){
    if(typeof key!=='string'||! /^[A-Za-z_][A-Za-z0-9_]*$/.test(key)||['__proto__','constructor','prototype'].includes(key))return fail();
    const d=Object.getOwnPropertyDescriptor(value,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();
    patch[key]=d.value;
    // Do not guess recursive merge/field-mask behavior for an unobserved schema.
    if(merge&&d.value&&typeof d.value==='object'&&!Array.isArray(d.value)
      &&!isDelete(d.value)&&!isServerTimestamp(d.value)&&!isTimestamp(d.value))return fail();
  }
  const expected=kind==='update'||merge?{...(previous??{})}:{};
  for(const [key,item]of Object.entries(patch)){
    if(isDelete(item)){
      if(kind==='create'||(kind==='set'&&!merge))return fail();
      delete expected[key];
    }else expected[key]=item;
  }
  return expected; // Still contains intended server transforms, NOT readback proof.
}
