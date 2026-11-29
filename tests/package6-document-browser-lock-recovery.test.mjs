// Actual current 45-file lock host + browser journey/recovery modules.
// Memory/Auth/Storage/signature/transport ports remain synthetic; no native or
// real-browser/download acceptance. Reuse pinned fixture construction only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {createSensitiveDocumentJourney} from '../assets/js/security/sensitive-document-journey.js';
import {createSensitiveApprovalRecovery} from '../assets/js/security/sensitive-approval-recovery.js';
const parent=new URL('./package6-document-download-lock-source.test.mjs',import.meta.url);
const source=fs.readFileSync(parent,'utf8');
assert.equal(createHash('sha256').update(source).digest('hex'),'afcf083e91fdcea0ae7be26d36b4964307a4f40aab9f6a6202aee0d32e36123e');
const stop=source.indexOf('async function ready()');assert.ok(stop>0);
const prefix=source.slice(0,stop).replace(/from '([^']+)'/g,(text,spec)=>spec.startsWith('.')?`from '${new URL(spec,parent).href}'`:text);
const {fixture}=await import('data:text/javascript;base64,'+Buffer.from(prefix+'\nexport {fixture};').toString('base64'));
const purpose='Synthetic browser lock recovery composition';
async function setup(mode){
 const f=fixture(),updates=[],inspections=[],requests=[],opened=[];let epoch=0;
 const auth=f.reviewerAuth();
 const capture=()=>{const generation=epoch;return {uid:auth.uid,projectId:'pal-safety-hub-staging',intakeId:f.intakeId,purpose,current:()=>generation===epoch};};
 const recovery=createSensitiveApprovalRecovery({captureContext:capture,inspect:async data=>{inspections.push(data);return f.routes.inspectSensitiveDownloadApprovalV1({auth,data});},publish:value=>updates.push(value)});
 const journey=createSensitiveDocumentJourney({captureUploadContext:()=>({current:()=>true}),captureReviewContext:capture,
  upload:async()=>{throw Error('not used');},loadStatus:async()=>{const r=await f.routes.getSensitiveIntakeVaultV1({auth,data:{intakeId:f.intakeId,purpose}});return {status:'loaded',files:r.vault.payrollIdFiles};},
  loadApprovals:async()=>{throw Error('not used');},approve:async()=>{throw Error('not used');},requestReview:async()=>{throw Error('not used');},
  requestDownload:async encoded=>{const data={intakeId:f.intakeId,path:decodeURIComponent(encoded),purpose};requests.push(data);const r=await f.routes.requestSensitiveIntakeDownloadV1({auth,data});
   if(r.status==='approval-required')return r;assert.equal(r.status,'authorized');opened.push(r.url);return {status:mode==='blocked'?'open-unconfirmed':'open-requested'};},
  approvalRecovery:recovery,publish:value=>updates.push(value)});
 const grant=await f.routes.createPublicIntakeUploadV2({data:{...f.publicRequest.data,folder:'payrollIdUploads',name:'synthetic.pdf',type:'Social Security Card',contentType:'application/pdf',size:9}});
 await f.put(grant.uploadUrl,Buffer.from('%PDF-test'),'application/pdf');
 await f.routes.finalizePublicIntakeUploadV2({data:{...f.publicRequest.data,authorizationId:grant.authorizationId,grantToken:grant.grantToken}});
 assert.equal((await journey.loadStatus()).counts.held,1);await journey.requestDownload(encodeURIComponent(grant.path));assert.equal(requests.length,0);
 await f.scan(grant.authorizationId);assert.equal((await journey.loadStatus()).counts.clean,1);
 assert.equal((await journey.requestDownload(encodeURIComponent(grant.path))).phase,'approval-required');
 const approval=[...f.rows].find(([p])=>p.startsWith('sensitiveDownloadApprovals/'));
 await f.routes.approveSensitiveIntakeDownloadV1({auth:f.adminAuth(),data:{approvalId:approval[0].split('/')[1]}});
 await journey.loadStatus();
 return {f,journey,grant,updates,requests,inspections,opened,approvalPath:approval[0],switchContext(){epoch++;}};
}
for(const mode of ['opened','blocked','before','after'])test(`current lock host and browser ${mode} response reconcile only by explicit audited inspection`,async()=>{
 const x=await setup(mode),path=encodeURIComponent(x.grant.path),objects=x.f.objectEntries();
 if(['before','after'].includes(mode))x.f.failure(mode);
 await x.journey.requestDownload(path);
 const expected=mode==='before'?'approved':'consumed';assert.equal(x.f.rows.get(x.approvalPath).state,expected);
 assert.equal(x.f.commits.length,mode==='before'?0:1);assert.equal(x.inspections.length,0);
 const requests=x.requests.length;await x.journey.requestDownload(path);assert.equal(x.requests.length,requests,'no stale resend after returned or lost open');
 const before=x.f.mutations.length,observed=await x.journey.recoverApproval();
 assert.equal(observed.state,expected);assert.equal(observed.downloadAuthorized,false);assert.equal(observed.deliveryConfirmed,false);
 assert.equal(x.inspections.length,1);assert.equal(x.f.mutations.length-before,2,'only the two real inspection audit writes');
 assert.equal(x.f.rows.get(x.approvalPath).state,expected);assert.equal(x.requests.length,requests);assert.deepEqual(x.f.objectEntries(),objects);
 assert.equal(x.f.reviewCounts().approvals,1);assert.equal(x.f.counts().deleteAttempts,0);
 assert.equal(x.opened.length,['opened','blocked'].includes(mode)?1:0);
 assert.doesNotMatch(JSON.stringify(x.updates),/PRIVATE|https:\/\/|approval-model|grantToken/);
 x.switchContext();await x.journey.recoverApproval();assert.equal(x.inspections.length,1,'changed context cannot query old approval');
});
