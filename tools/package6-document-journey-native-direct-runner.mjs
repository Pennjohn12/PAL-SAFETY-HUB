// Direct handler qualification only. Auth, Storage, scanner identity and PUT
// remain explicit models. No HTTP server/browser/native Storage acceptance.
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {buildDocumentDownloadLockSource} from './package6-document-download-lock-source.mjs';
const usedRuntimes=new WeakSet();
const modelModules=new Map();
const pins=Object.freeze({
 'package6-document-review-fixture.mjs':'47934b67677ab46742205d6f789a3c219a272c9767b3738f2cad1c0cf2a0d502',
 'package6-document-journey-fixture.mjs':'b89800e04eeb259f8e02f8e8f0a52fdb8c0925c993e5f18f9b11b901a7f65bcf',
 'package6-document-server-fixture.mjs':'1942e6207dd2bb9ea4f81bc968c5978a3803c3ab9812ba3d71d7a772b3cb4ea8',
 'sensitive-payroll-review-fixture.mjs':'97618a4304d93b9aeb417572d0f461244e3bd4683401aa1a52206d74d039df48'});
export async function createDocumentJourneyModeledPorts({intakeId}){
 const sources=new Map();
 for(const [name,hash]of Object.entries(pins)){const bytes=fs.readFileSync(new URL('../tests/helpers/'+name,import.meta.url));assert.equal(createHash('sha256').update(bytes).digest('hex'),hash);sources.set(name,bytes.toString('utf8'));}
 // The ordinary payroll fixture imports an unrelated CJS service. Retain only
 // its synthetic identity constants; never evaluate that fixture or service.
 const identity=`function payrollReviewFixture(){const uid='reviewer-1',email='reviewer@example.invalid';return {uid,
 profile:{uid,email,role:'office',accessLevel:'office',accountState:'active',disabled:false,sensitiveVaultAccess:true},
 user:{uid,email,disabled:false,emailVerified:true,tokensValidAfterTime:new Date(0).toISOString(),multiFactor:{enrolledFactors:[{uid:'factor-1',factorId:'phone'}]}},
 auth:{uid,token:{email,email_verified:true,auth_time:950,iat:950,exp:2000,firebase:{sign_in_second_factor:'phone',second_factor_identifier:'factor-1'}}}};}`;
 const oldImport="import {payrollReviewFixture} from './sensitive-payroll-review-fixture.mjs';";
 assert.equal(sources.get('package6-document-server-fixture.mjs').split(oldImport).length,2);
 sources.set('package6-document-server-fixture.mjs',sources.get('package6-document-server-fixture.mjs').replace(oldImport,identity));
 function link(name){if(modelModules.has(name))return modelModules.get(name);const source=sources.get(name).replace(/from '([^']+)'/g,(all,spec)=>{
  if(spec.startsWith('node:'))return all;
  return `from '${spec.startsWith('./')?link(spec.slice(2)):new URL('../tests/helpers/'+spec,import.meta.url).href}'`;
 });const url='data:text/javascript;base64,'+Buffer.from(source).toString('base64');modelModules.set(name,url);return url;}
 const {createDocumentReviewFixture}=await import(link('package6-document-review-fixture.mjs'));
 const f=createDocumentReviewFixture({intakeId}),old=f.identity.uid,officeUid='synthetic-office-1',adminUid='synthetic-admin-2',employeeUid='synthetic-employee-3';
 f.users.delete(old);f.rows.delete('users/'+old);f.identity.uid=officeUid;
 Object.assign(f.identity.profile,{uid:officeUid,email:officeUid+'@example.invalid'});
 Object.assign(f.identity.user,{uid:officeUid,email:officeUid+'@example.invalid'});
 Object.assign(f.identity.auth,{uid:officeUid});f.identity.auth.token.email=officeUid+'@example.invalid';
 f.users.set(officeUid,f.identity.user);f.rows.set('users/'+officeUid,f.identity.profile);
 for(const uid of [adminUid,employeeUid]){f.users.get(uid).email=uid+'@example.invalid';f.rows.get('users/'+uid).email=uid+'@example.invalid';}
 f.enable();
 const {loadDocumentHost}=await import(link('package6-document-server-fixture.mjs'));
 return Object.freeze({fixture:f,routeDependencies:f.options,officeUid,adminUid,employeeUid,capabilityToken:f.request.data.token,loadDocumentHost,
  modelAuth:true,modelStorage:true,modelScanner:true,nativeQualified:false});
}
export async function runDocumentJourneyDirectHandlers({runtime,plan,fixture:f,assertScope,loadDocumentHost}){
 assert.equal(usedRuntimes.has(runtime),false);usedRuntimes.add(runtime);
 assert.equal(runtime.assertReady(),true);assert.equal(assertScope(),true);
 const carrier=runtime.hostDependencies();assert.equal(carrier,f.options);
 assert.equal(typeof loadDocumentHost,'function');
 const routes=loadDocumentHost(buildDocumentDownloadLockSource())(carrier),db=runtime.database();
 assert.equal(carrier.getFirestore(carrier.app),db);
 const stages=[],denials=[],purpose='Synthetic payroll identity review';let grant,pending;
 const health=()=>{assert.equal(assertScope(),true);assert.equal(runtime.assertReady(),true);};
 const counts=()=>{const d=runtime.diagnostic().runtime.canonical;return {ledger:d.ledger,journal:d.journal};};
 const denied=async(name,action,code)=>{health();const before=counts();let error;try{await action();}catch(e){error=e;}health();assert.equal(error?.code,code);assert.deepEqual(counts(),before);denials.push(name);};
 // These deny before writes or dynamic reads, preserving canonical budgets.
 await denied('UNAUTHENTICATED_STATUS',()=>routes.getSensitiveIntakeVaultV1({data:{intakeId:plan.intakeId,purpose}}),'permission-denied');
 await denied('EMPLOYEE_STATUS',()=>routes.getSensitiveIntakeVaultV1({auth:f.employeeAuth(),data:{intakeId:plan.intakeId,purpose}}),'permission-denied');
 await denied('OFFICE_APPROVAL_QUEUE',()=>routes.listSensitiveVaultApprovalsV1({auth:f.reviewerAuth(),data:{purpose}}),'permission-denied');
 const step=async(name,fn)=>{health();const value=await fn();health();stages.push(name);return value;};
 const status=()=>routes.getSensitiveIntakeVaultV1({auth:f.reviewerAuth(),data:{intakeId:plan.intakeId,purpose}});
 const queue=()=>routes.listSensitiveVaultApprovalsV1({auth:f.adminAuth(),data:{purpose}});
 const request=()=>routes.requestSensitiveIntakeDownloadV1({auth:f.reviewerAuth(),data:{intakeId:plan.intakeId,path:grant.path,purpose}});
 grant=await step('ISSUE',()=>routes.createPublicIntakeUploadV2({data:{...f.request.data,folder:'payrollIdUploads',name:plan.file.name,type:plan.file.label,contentType:plan.file.contentType,size:plan.file.size}}));
 await f.put(grant.uploadUrl,Buffer.from('%PDF-test'),'application/pdf');health();
 const finish={data:{...f.request.data,authorizationId:grant.authorizationId,grantToken:grant.grantToken}};
 const finalized=await step('FINALIZE',()=>routes.finalizePublicIntakeUploadV2(finish));
 assert.equal(finalized.status,'quarantined');assert.equal(finalized.record.path,grant.path);assert.equal(finalized.record.downloadable,false);
 assert.equal((await step('FINALIZE_REPLAY',()=>routes.finalizePublicIntakeUploadV2(finish))).replayed,true);
 const quarantine=await step('QUARANTINE_STATUS',status);
 assert.equal(quarantine.vault.payrollIdFiles.length,1);assert.equal(quarantine.vault.payrollIdFiles[0].path,grant.path);
 assert.equal(quarantine.vault.payrollIdFiles[0].malwareScanStatus,'pending');assert.equal(quarantine.vault.payrollIdFiles[0].downloadable,false);
 await step('SCAN',async()=>{
  // Deliberately read the admitted grant from the actual owned database, never
  // fixture.scan(), whose closure retains the unqualified in-memory rows.
  const snapshot=await db.doc('publicIntakeUploadAuthorizations/'+grant.authorizationId).get();health();assert.equal(snapshot.exists,true);const row=snapshot.data();let reply;
  await routes.recordInitialScanResultV1({method:'POST',rawHeaders:['Authorization','Bearer c3ludGhldGlj.aGVhZGVy.c2lnbmF0dXJl'],body:{result:'clean',authorizationId:grant.authorizationId,intakeId:plan.intakeId,folder:'payrollIdUploads',scanObjectPath:row.scanObjectPath,scanObjectGeneration:row.scanObjectGeneration,sha256:row.objectIdentity.sha256,clamVersion:'synthetic only',scannedAt:new Date().toISOString(),originalIdentity:row.objectIdentity}},
   {status:code=>({json:body=>{assert.equal(reply,undefined);reply={code,body};return reply;}})});
  assert.equal(reply?.code,200);assert.deepEqual(reply.body,{status:'clean'});
 });
 const clean=await step('CLEAN_STATUS',status);assert.equal(clean.vault.payrollIdFiles.length,1);
 assert.equal(clean.vault.payrollIdFiles[0].path,grant.path);assert.equal(clean.vault.payrollIdFiles[0].malwareScanStatus,'clean');assert.equal(clean.vault.payrollIdFiles[0].downloadable,false);
 pending=await step('APPROVAL_REQUEST',request);assert.equal(pending.status,'approval-required');
 const approvals=(await step('PENDING_QUEUE',queue)).approvals;assert.equal(approvals.length,1);
 assert.equal(approvals[0].id,pending.approvalId);assert.equal(approvals[0].path,grant.path);assert.equal(approvals[0].intakeId,plan.intakeId);assert.equal(approvals[0].requesterUid,f.reviewerAuth().uid);
 assert.equal((await step('APPROVE',()=>routes.approveSensitiveIntakeDownloadV1({auth:f.adminAuth(),data:{approvalId:pending.approvalId}}))).status,'approved');
 assert.equal((await step('EMPTY_QUEUE',queue)).approvals.length,0);
 const approved=await step('APPROVED_STATUS',status);assert.equal(approved.vault.payrollIdFiles[0].path,grant.path);assert.equal(approved.vault.payrollIdFiles[0].malwareScanStatus,'clean');
 const download=await step('DOWNLOAD',request);assert.equal(download.status,'authorized');assert.match(download.url,/^https:\/\/download\.example\.invalid\/modeled-generation-[0-9]+$/);
 // One additional admitted bounded read, not a query or new path allowance.
 const consumed=await db.doc('sensitiveDownloadApprovals/'+pending.approvalId).get();health();assert.equal(consumed.exists,true);
 assert.equal(consumed.data().state,'consumed');assert.equal(consumed.data().requesterUid,f.reviewerAuth().uid);assert.equal(consumed.data().path,grant.path);
 // ISSUED PUT is a modeled stage, not another native write operation.
 stages.splice(1,0,'MODELED_PUT');assert.equal(stages.length,13);assert.equal(denials.length,3);
 const objects=f.objectEntries();assert.equal(objects.length,2);for(const object of objects)assert.deepEqual(object.bytes,Buffer.from('%PDF-test'));
 assert.equal(f.counts().deleteAttempts,0);assert.equal(f.reviewCounts().downloads,1);
 const result=await runtime.validate();assert.equal(assertScope(),true);
 return Object.freeze({stages:Object.freeze(stages),denials:Object.freeze(denials),result,acceptanceReadStreams:2,modelAuth:true,modelStorage:true,modelScanner:true,
  httpClientAcceptance:false,nativeQualified:false,executionReady:false});
}

