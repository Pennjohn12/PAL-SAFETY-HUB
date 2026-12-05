// In-memory inactive six-route assembly. Never loads the configured backend,
// evaluates SDKs, registers endpoints, initializes an app or emits an artifact.
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildVaultAuthCandidate} from './package6-vault-auth-candidate.mjs';
import {buildPayrollFlowSource} from './package6-payroll-flow-source.mjs';
import {inspectLegacyRequires} from './package8-legacy-backend-source.mjs';
const ENTRY='functions-public-intake/sensitive-vault-routes-candidate.js';
const ACTOR='functions-public-intake/sensitive-vault-actor-candidate.js';
const ACTOR_PIN='09fcb7e68960e897842831f15b30cc2c4a70f571775d8db8789a385bd603fbe2';
const sha=value=>createHash('sha256').update(value).digest('hex');
const deny=()=>{throw Error('P6_VAULT_ROUTES_SOURCE_DENIED');};
function section(source,start,end){
  const a=source.indexOf(start),b=source.indexOf(end,a+start.length);
  if(a<0||b<=a||source.indexOf(start,a+start.length)!==-1)return deny();
  return source.slice(a,b).trim();
}
export function buildVaultRoutesSource(readActor=()=>{
  const url=new URL('../'+ACTOR,import.meta.url),stat=fs.lstatSync(url);
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>32768)return deny();
  return fs.readFileSync(url);
}){
  const candidate=buildVaultAuthCandidate(),source=candidate.source,raw=readActor();
  if(!Buffer.isBuffer(raw)||sha(raw)!==ACTOR_PIN)return deny();
  const helpers=[['function text(','function hashToken('],['function safeFileName(','function uploadRequest('],
    ['async function requireFreshSensitiveVaultActor(','function requireVaultActor('],
    ['function vaultRef(','async function writeInitialScanAuditOnce(']].map(([a,b])=>section(source,a,b));
  const routes=[
    section(source,'exports.getSensitiveIntakeVaultV1 =','exports.requestIntakeCertificationDownloadV1 ='),
    section(source,'exports.requestSensitiveIntakeDownloadV1 =','exports.recordSensitiveFalsePositiveRescanV1 ='),
    section(source,'exports.approveSensitiveFalsePositiveReviewV1 =','async function recordInitialScanResult(')
  ].join('\n');
  const emitted=`'use strict';
const crypto=require('node:crypto');
const {createSensitiveVaultActorCandidate}=require('./sensitive-vault-actor-candidate');
const {chainedAuditEvent,mayApproveFalsePositive,mayAuthorizeDownload,normalizeObjectIdentity,sameObjectIdentity,validatePurpose}=require('./sensitive-vault-policy');
function createSensitiveVaultRoutesCandidate(options){
  const keys=['db','authApi','bucket','rescanBucket','FieldValue','Timestamp','HttpsError','readActivationMode','readProjectId','readScannerPrincipal'];
  if(!options||Object.getPrototypeOf(options)!==Object.prototype||Reflect.ownKeys(options).length!==keys.length)throw Error('P6_VAULT_ROUTES_PORTS_DENIED');
  const p={};for(const key of keys){const d=Object.getOwnPropertyDescriptor(options,key);if(!d||!Object.hasOwn(d,'value'))throw Error('P6_VAULT_ROUTES_PORTS_DENIED');p[key]=d.value;}
  const {db,FieldValue,Timestamp,HttpsError}=p;
  if(['HttpsError','readActivationMode','readProjectId','readScannerPrincipal'].some(k=>typeof p[k]!=='function')||
    typeof db?.collection!=='function'||typeof db.runTransaction!=='function'||typeof p.authApi?.getUser!=='function'||
    typeof p.bucket?.file!=='function'||typeof p.rescanBucket?.file!=='function'||typeof FieldValue?.serverTimestamp!=='function'||
    typeof Timestamp?.fromMillis!=='function'||typeof Timestamp?.fromDate!=='function')throw Error('P6_VAULT_ROUTES_PORTS_DENIED');
  const gate=()=>{if(p.readProjectId()!=='pal-safety-hub-staging'||p.readActivationMode()!=='enabled')throw new HttpsError('failed-precondition','Protected vault access is unavailable.');};
  // These mandatory host ports are not evidence of same-app/native authority.
  // A separately reviewed native adapter must bind exact app/buckets/providers.
  const admin={auth:()=>{gate();return p.authApi;},storage:()=>{gate();return {bucket:name=>{gate();if(name!==undefined&&name!==p.rescanBucket.name)throw new HttpsError('failed-precondition','Protected vault access is unavailable.');return name===undefined?p.bucket:p.rescanBucket;}};}};
  const process={env:new Proxy({}, {get:(_target,key)=>key==='GCLOUD_PROJECT'?p.readProjectId():key==='PAL_P6_VAULT_ACTIVATION_MODE'?p.readActivationMode():key==='PAL_TRUSTED_SCANNER_IDENTITY'?p.readScannerPrincipal():undefined})};
  const RESCAN_BUCKET={value:()=>p.rescanBucket.name},VAULT_RUNTIME=Object.freeze({}),exports={};
  const console=Object.freeze({error:()=>{}}); // Never inspect or emit provider errors.
  const onCall=(_options,handler)=>async request=>{
    gate();try{const result=await handler(request);gate();await requireFreshSensitiveVaultActor(request.auth);gate();return result;}
    catch(error){if(error instanceof HttpsError)throw error;throw new HttpsError('permission-denied','Protected vault access is unavailable.');}
  };
  ${helpers.join('\n')}
  ${routes}
  return Object.freeze(exports);
}
module.exports={createSensitiveVaultRoutesCandidate};
`;
  new vm.Script(emitted); // Parse only, never execute generated module here.
  const pool={...buildPayrollFlowSource().files,[ACTOR]:raw.toString('utf8'),[ENTRY]:emitted},files={};
  function visit(name){
    if(Object.hasOwn(files,name))return;
    if(!Object.hasOwn(pool,name))return deny();files[name]=pool[name];
    if(name.endsWith('.json')){JSON.parse(files[name]);return;}
    for(const spec of inspectLegacyRequires(files[name])){
      if(['crypto','node:crypto','node:util'].includes(spec))continue;
      if(!spec.startsWith('.')||spec.includes('\\')||spec.includes(':'))return deny();
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(target.startsWith('../')||target.startsWith('/'))return deny();
      if(!path.posix.extname(target))target+='.js';visit(target);
    }
  }
  visit(ENTRY);
  return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({entry:ENTRY,
    factory:'createSensitiveVaultRoutesCandidate',routes:candidate.routes,baseSha256:candidate.baseSha256,
    executionReady:false,state:'INACTIVE_COMPLETE_LOCAL_ROUTE_CLOSURE_NOT_NATIVE_HTTP_OR_STORAGE_QUALIFIED',
    files:Object.freeze(Object.keys(files).sort().map(name=>Object.freeze({path:name,bytes:Buffer.byteLength(files[name]),sha256:sha(files[name])})))})});
}
