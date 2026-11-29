// Inactive successor only. Reuse the existing Office/certification policy and
// current session binding; never route ordinary certificates through vault grants.
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildDocumentDownloadLockSource} from './package6-document-download-lock-source.mjs';
import {inspectLegacyRequires} from './package8-legacy-backend-source.mjs';
const PRIOR='f345046c620d2ccf1cfd090fde1d5edf4a2279ad4f34098ba267af0a970bc446';
const INDEX='functions-public-intake/index.js',INDEX_PIN='21609f2fae290203538d3bb5d54a7b3020f2129463d6236a2327f463d3016536';
const OFFICE='functions-public-intake/office-actor-policy.js',OFFICE_PIN='f078a6b0ba95341e7cfac347b8a275c53248eb200ccee0002b7adcc879869ac0';
const ENTRY='functions-public-intake/document-journey-host-with-certification-candidate.js';
const CERT='functions-public-intake/certification-download-candidate.js',ROUTE='requestIntakeCertificationDownloadV1';
const hash=value=>createHash('sha256').update(value).digest('hex');
const deny=()=>{throw Error('P6_DOCUMENT_CERTIFICATION_SOURCE_DENIED');};
function once(source,before,after){if(source.split(before).length!==2)return deny();return source.replace(before,()=>after);}
function section(source,start,end){
  const a=source.indexOf(start),b=source.indexOf(end,a+start.length);
  if(a<0||b<=a||source.indexOf(start,a+start.length)!==-1)return deny();return source.slice(a,b).trim();
}
function readSource(name){
  const url=new URL('../'+name,import.meta.url),stat=fs.lstatSync(url);
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>160000)return deny();return fs.readFileSync(url);
}
export function buildDocumentCertificationSource(readPrior=buildDocumentDownloadLockSource,read=readSource){
  const prior=readPrior(),raw=read(INDEX),office=read(OFFICE);
  if(hash(JSON.stringify(prior))!==PRIOR||!Buffer.isBuffer(raw)||hash(raw)!==INDEX_PIN||
    !Buffer.isBuffer(office)||hash(office)!==OFFICE_PIN)return deny();
  const legacy=raw.toString('utf8').replace(/\r\n/g,'\n');
  const helpers=[section(legacy,'function text(','function hashToken('),section(legacy,'function safeFileName(','function uploadRequest(')];
  let audit=section(legacy,'async function writeVaultAudit(','async function writeInitialScanAuditOnce(');
  audit=once(audit,'async function writeVaultAudit(input) {','async function writeVaultAudit(input, verifyCurrent) {');
  audit=once(audit,'  await db.runTransaction(async transaction => {','  const committed = await db.runTransaction(async transaction => {');
  audit=once(audit,'    const head = await transaction.get(headRef);','    const head = await transaction.get(headRef);\n    await verifyCurrent(transaction);');
  audit=once(audit,'  });\n  return eventId;','    return true;\n  }, { maxAttempts: 1 });\n  if (committed !== true) fail();\n  return eventId;');
  let route=section(legacy,'exports.'+ROUTE+' =','exports.requestSensitiveIntakeDownloadV1 =');
  route=once(route,'  const actor = await officeActor(request.auth);',`  const actor = await officeActor(request.auth);
  const fresh = async () => {
    const current = await officeActor(request.auth);
    if (current.uid !== actor.uid || current.email !== actor.email || current.role !== actor.role) fail();
  };`);
  route=once(route,'  const path = text(request.data?.path, 1024);',String.raw`  const path = text(request.data?.path, 1024);
  if (!/^[A-Za-z0-9_-]{1,180}$/.test(intakeId) || intakeId !== request.data.intakeId || path !== request.data.path) fail();
  const prefix = 'quarantine/newHireIntakes/' + intakeId + '/certUploads/';
  const leaf = path.slice(prefix.length);
  if (!path.startsWith(prefix) || !leaf || leaf === '.' || leaf === '..' || /[\\/\u0000-\u001f\u007f]/.test(leaf)) fail();`);
  route=once(route,"  const intake = await db.collection('newHireIntakes').doc(intakeId).get();",`  const intakeRef = db.collection('newHireIntakes').doc(intakeId);
  const intake = await intakeRef.get();
  await fresh();`);
  route=once(route,"  const record = (Array.isArray(intake.data()?.certFiles) ? intake.data().certFiles : []).find(item => item?.path === path);",`  const select = snapshot => {
    const records = snapshot.exists && snapshot.data()?.certFiles;
    const matches = Array.isArray(records) ? records.filter(item => item?.path === path) : [];
    if (matches.length !== 1) fail();
    return matches[0];
  };
  const record = select(intake);`);
  route=once(route,"  if (!mayAuthorizeDownload({ scanState: record.malwareScanStatus, recordedIdentity: record.objectIdentity, currentIdentity,\n    entitled: true, disabled: false, purpose })) throw new HttpsError('failed-precondition', 'This certification is not verified clean and available.');",`  const verifyRecord = async transaction => {
    const snapshot = transaction ? await transaction.get(intakeRef) : await intakeRef.get();
    await fresh();
    const selected = select(snapshot);
    if (!mayAuthorizeDownload({ scanState: selected.malwareScanStatus, recordedIdentity: selected.objectIdentity, currentIdentity,
      entitled: true, disabled: false, purpose, falsePositiveReviewRequired: selected.falsePositiveReviewRequired === true,
      falsePositiveApproved: selected.falsePositiveApproved === true })) fail();
  };
  await verifyRecord();`);
  route=once(route,'  let url;','  let url;\n  const expires = clock() + 5 * 60000;');
  route=once(route,"    [url] = await file.getSignedUrl({ version: 'v4', action: 'read', expires: Date.now() + 5 * 60000,",`    await fresh();
    [url] = await file.getSignedUrl({ version: 'v4', action: 'read', expires,`);
  route=once(route,"    await writeVaultAudit({ action: 'vault-download'",`    if (typeof url !== 'string' || !url.startsWith('https://')) fail();
    await fresh();
    await writeVaultAudit({ action: 'vault-download'`);
  route=once(route,"reason: 'verified-clean-certification' });","reason: 'verified-clean-certification' }, verifyRecord);");
  route=once(route,"    console.error('certification-download-failed', { stage: url ? 'audit' : 'signing', code: text(error?.code, 80), name: text(error?.name, 80) });",'    // Do not inspect or emit provider errors, signed URLs or request contents.');
  route=once(route,"  return { status: 'authorized', url, expiresAt: new Date(Date.now() + 5 * 60000).toISOString() };",`  await verifyRecord();
  await fresh();
  if (clock() >= expires) fail();
  return { status: 'authorized', url, expiresAt: new Date(expires).toISOString() };`);
  const emitted=`'use strict';
const crypto=require('node:crypto');
const {authorizeOfficeActor}=require('./office-actor-policy');
const {bindLinkedFieldSessionAuth}=require('../functions/linked-field-session-service');
const {chainedAuditEvent,mayAuthorizeDownload,normalizeObjectIdentity,validatePurpose}=require('./sensitive-vault-policy');
function createCertificationDownloadCandidate(p){
  // Only the already-guarded whole-host ports are supplied. No SDK construction.
  const {db,FieldValue,Timestamp,HttpsError}=p;
  const fail=()=>{throw new HttpsError('permission-denied','The certification remains protected and could not be opened.');};
  const gate=()=>{if(p.readProjectId()!=='pal-safety-hub-staging'||p.readActivationMode()!=='enabled')fail();};
  const clock=()=>{const value=p.now();if(!Number.isSafeInteger(value)||value<0)fail();return value;};
  async function officeActor(auth){
    gate();
    const bound=bindLinkedFieldSessionAuth(auth,p.authApi,()=>Math.floor(clock()/1000));
    const capture=async()=>{
      const snapshot=await db.collection('users').doc(bound.auth.uid).get();gate();
      const profile=snapshot.exists?snapshot.data():null;
      if(!profile||profile.operationLock!=null||profile.factorOperationLock!=null)fail();
      const actor=authorizeOfficeActor({auth:bound.auth,profile});
      return Object.freeze({uid:actor.uid,email:actor.email,role:actor.role});
    };
    const first=await capture();await bound.authApi.getUser(bound.auth.uid);gate();
    const last=await capture();
    if(first.uid!==last.uid||first.email!==last.email||first.role!==last.role)fail();
    return first;
  }
  const admin={storage:()=>({bucket:()=>{gate();return p.bucket;}})},exports={},VAULT_RUNTIME={};
  const onCall=(_options,handler)=>async incoming=>{
    gate();try{
      // Capture server-verified identity and the three primitive request fields
      // before the first await. Later mutations cannot redirect this operation.
      const bound=bindLinkedFieldSessionAuth(incoming.auth,p.authApi,()=>Math.floor(clock()/1000));
      const data={};for(const key of ['intakeId','path','purpose']){
        const d=Object.getOwnPropertyDescriptor(incoming.data??{},key);
        if(!d||!Object.hasOwn(d,'value')||typeof d.value!=='string')fail();data[key]=d.value;
      }
      const request=Object.freeze({auth:bound.auth,data:Object.freeze(data)});
      const result=await handler(request);gate();return result;
    }catch(error){if(error instanceof HttpsError)throw error;fail();}
  };
  ${helpers.join('\n')}
  ${audit}
  ${route}
  return Object.freeze(exports);
}
module.exports={createCertificationDownloadCandidate};
`;
  let host=prior.files[prior.manifest.entry];
  host=once(host,"const {createSensitiveVaultRoutesCandidate}=require('./sensitive-vault-routes-candidate');",`const {createSensitiveVaultRoutesCandidate}=require('./sensitive-vault-routes-candidate');
const {createCertificationDownloadCandidate}=require('./certification-download-candidate');`);
  host=once(host,'  const reader=createMinimizedPublicIntakeCandidate',`  const certifications=createCertificationDownloadCandidate({db,authApi,bucket:bucket(p.expectedBucket),
    FieldValue:p.FieldValue,Timestamp:p.Timestamp,HttpsError:p.HttpsError,readActivationMode:p.readActivationMode,readProjectId:project,now:p.now});
  const reader=createMinimizedPublicIntakeCandidate`);
  host=once(host,"  for(const [name,handler]of Object.entries(vault))callable(name,handler,30,'256MiB',10);",`  for(const [name,handler]of Object.entries(vault))callable(name,handler,30,'256MiB',10);
  callable('${ROUTE}',certifications.${ROUTE},30,'256MiB',10);`);
  const files={...prior.files,[CERT]:emitted,[ENTRY]:host};delete files[prior.manifest.entry];
  if(Object.hasOwn(files,OFFICE)&&files[OFFICE]!==office.toString('utf8'))return deny();files[OFFICE]=office.toString('utf8');
  for(const [name,source]of Object.entries(files)){
    if(name.endsWith('.json'))continue;new vm.Script(source,{filename:name});
    for(const spec of inspectLegacyRequires(source)){
      if(['crypto','node:crypto','node:util'].includes(spec))continue;
      if(!spec.startsWith('.')||spec.includes('\\')||spec.includes(':'))return deny();
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(!path.posix.extname(target))target+='.js';if(!Object.hasOwn(files,target))return deny();
    }
  }
  return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({...prior.manifest,entry:ENTRY,
    routes:Object.freeze([...prior.manifest.routes,ROUTE]),priorBundleSha256:PRIOR,
    state:'INACTIVE_CERTIFICATION_COMPATIBILITY_SUCCESSOR_NOT_NATIVE_QUALIFIED',executionReady:false,nativeQualified:false,cleanupReady:false,
    certification:Object.freeze({route:ROUTE,sourceSha256:INDEX_PIN,officePolicySha256:OFFICE_PIN,
      authority:'EXISTING_OFFICE_POLICY_WITH_CURRENT_AUTH_SESSION_AND_OPERATION_LOCK_CHECKS',requiresSensitiveVaultGrant:false,
      requiresNewMfaPolicy:false,objectFolder:'certUploads',auditWrites:2,approvalWrites:0,maxAttempts:1,
      sameGeneration:true,noAutomaticRetry:true,nativeQualified:false}),
    files:Object.freeze(Object.keys(files).sort().map(name=>Object.freeze({path:name,bytes:Buffer.byteLength(files[name]),sha256:hash(files[name])}))),
    missingEvidence:Object.freeze([...prior.manifest.missingEvidence,
      'same-version ordinary certification route: real Auth, record/audit transaction, private Storage generation and signed delivery',
      'updated native manifest/ownership bounds for certification acceptance; earlier payroll native plans remain unchanged and cannot qualify this successor'])})});
}
