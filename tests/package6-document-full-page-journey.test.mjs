// One shared current host state; actual saved page upload/review/recovery mounts.
// No live browser, native SDK, real Auth/Storage or delivered-download claim.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createFullPageFixture} from './helpers/package6-document-full-page-fixture.mjs';
test('saved page explicit readonly upload confirmation through independent approval and blocked-open recovery uses one current host',async()=>{
 const {server:s,upload:u,office:o,admin:a,scan}=createFullPageFixture();
 await assert.rejects(u.run());assert.equal(u.calls.filter(x=>x.kind==='confirm').length,0);assert.equal(u.nodes.get(u.firstId).files[0],u.firstFile);
 const beforeConfirm=u.state(),beforeMutations=s.mutations.length;
 const receipt=await u.c.window.recoverSensitiveUpload();assert.ok(receipt);assert.equal(receipt.replayed,true);assert.equal(receipt.status,'quarantined');
 assert.deepEqual(JSON.parse(JSON.stringify(receipt)),JSON.parse(JSON.stringify(u.replies.at(-1))));assert.equal(u.state(),beforeConfirm);assert.equal(s.mutations.length,beforeMutations,'read-only reader creates no audit or document effects');
 assert.equal(u.calls.filter(x=>x.kind==='grant').length,1);assert.equal(u.calls.filter(x=>x.kind==='finalize').length,1);assert.equal(u.calls.filter(x=>x.kind==='confirm').length,1);assert.equal(u.xhrSends.length,1);
 const original=u.calls.find(x=>x.kind==='finalize').data,confirmed=u.calls.find(x=>x.kind==='confirm').data;
 assert.equal(confirmed,original);assert.equal(Object.isFrozen(original),true);assert.deepEqual(Object.keys(original).sort(),['authorizationId','expirationDate','grantToken','intakeId','notes','token']);
 assert.equal(u.nodes.get(u.firstId).files.length,0);assert.equal((await u.run()).length,0);assert.equal(u.delays.length,0);
 const path=receipt.record.path;assert.equal((await o.status()).counts.held,1);await o.request(path);
 assert.equal(o.calls.filter(x=>x.route==='requestSensitiveIntakeDownloadV1').length,0);
 const grants=[...s.rows].filter(([p])=>p.startsWith('publicIntakeUploadAuthorizations/'));assert.equal(grants.length,1);
 assert.deepEqual(await scan(grants[0][0].split('/')[1]),{code:200,body:{status:'clean'}});
 assert.equal((await o.status()).counts.clean,1);assert.equal((await o.request(path)).phase,'approval-required');
 const pending=o.calls.find(x=>x.route==='requestSensitiveIntakeDownloadV1').result;assert.equal(pending.status,'approval-required');assert.equal(Object.hasOwn(pending,'url'),false);
 assert.equal((await a.queue()).count,1);assert.equal((await a.approve(pending.approvalId)).phase,'approved');
 assert.equal((await o.status()).counts.clean,1);await o.request(path);
 const approvalPath='sensitiveDownloadApprovals/'+pending.approvalId,row=s.rows.get(approvalPath);
 assert.equal(row.state,'consumed');assert.notEqual(row.requesterUid,row.approverUid);assert.equal(s.commits.length,1);assert.equal(o.opened.length,1);
 const requests=o.calls.filter(x=>x.route==='requestSensitiveIntakeDownloadV1').length,objects=s.objectEntries(),mutations=s.mutations.length;
 await o.request(path);assert.equal(o.calls.filter(x=>x.route==='requestSensitiveIntakeDownloadV1').length,requests);
 const recovery=await o.recover();assert.equal(recovery.state,'consumed',JSON.stringify({recovery,calls:o.calls.map(x=>({route:x.route,error:x.error?.message})),messages:o.messages}));assert.equal(recovery.downloadAuthorized,false);assert.equal(recovery.deliveryConfirmed,false);
 assert.equal(o.calls.filter(x=>x.route==='inspectSensitiveDownloadApprovalV1').length,1);assert.equal(s.mutations.length-mutations,2);
 assert.deepEqual(s.objectEntries(),objects);assert.equal(s.rows.get(approvalPath).state,'consumed');assert.equal(s.commits.length,1);
 assert.equal(s.counts().puts,1);assert.equal(s.counts().copies,1);assert.equal(s.counts().recordedUploads,1);assert.equal(s.counts().deleteAttempts,0);assert.equal(s.reviewCounts().approvals,1);
 for(const object of objects)assert.ok(object.bytes.equals(u.bytes));assert.equal(u.timers.size,0);assert.equal(u.xhrErrors.length,0);
});
for(const mode of ['changed-file','changed-context','reader-denial'])test('explicit upload confirmation '+mode+' cannot unlock the unresolved batch',async()=>{
 const {server:s,upload:u}=createFullPageFixture();await assert.rejects(u.run());const snapshot=u.state(),before=s.mutations.length;
 if(mode==='changed-file')u.nodes.get(u.firstId).files=[u.otherFile];
 if(mode==='changed-context')u.c.publicNewHireAccessToken='changed-capability';
 if(mode==='reader-denial')s.disable();
 assert.equal(await u.c.window.recoverSensitiveUpload(),undefined);assert.equal(u.clears.length,0);await assert.rejects(u.run());
 assert.equal(u.state(),snapshot);assert.equal(s.mutations.length,before);assert.equal(u.calls.filter(x=>x.kind==='grant').length,1);assert.equal(u.calls.filter(x=>x.kind==='finalize').length,1);assert.equal(u.xhrSends.length,1);
 assert.equal(u.calls.filter(x=>x.kind==='confirm').length,mode==='reader-denial'?1:0);
});
test('disabled candidate retains prior finalizer replay and never constructs reader action',async()=>{
 const {upload:u}=createFullPageFixture({enabled:false});const [receipt]=await u.run();assert.equal(receipt.replayed,true);
 assert.equal(await u.c.window.recoverSensitiveUpload(),undefined);assert.equal(u.calls.filter(x=>x.kind==='finalize').length,2);assert.equal(u.calls.filter(x=>x.kind==='confirm').length,0);assert.equal(u.xhrSends.length,1);
});
test('reselected same File in a new batch cannot settle using an earlier confirmed receipt',async()=>{
 const {server:s,upload:u}=createFullPageFixture();await assert.rejects(u.run());const first=await u.c.window.recoverSensitiveUpload();assert.ok(first);
 assert.equal(u.clears.length,1);u.nodes.get(u.firstId).files=[u.firstFile];
 await assert.rejects(u.run());const before=u.state(),mutations=s.mutations.length,confirmCalls=u.calls.filter(x=>x.kind==='confirm').length;
 assert.equal(await u.c.window.recoverSensitiveUpload(),undefined);assert.equal(u.nodes.get(u.firstId).files[0],u.firstFile);assert.equal(u.clears.length,1);
 assert.equal(u.calls.filter(x=>x.kind==='confirm').length,confirmCalls);assert.equal(u.state(),before);assert.equal(s.mutations.length,mutations);
 await assert.rejects(u.run());assert.equal(u.state(),before);assert.equal(s.rows.get('newHireIntakes/intake-1').payrollIdUploadCount,1);
});

test('enabled candidate normal acknowledgement finalizes once and retires the exact selected File',async()=>{
 const {server:s,upload:u}=createFullPageFixture({loseFirstAck:false});const [receipt]=await u.run();
 assert.equal(receipt.status,'quarantined');assert.equal(receipt.replayed,undefined);assert.equal(u.calls.filter(x=>x.kind==='finalize').length,1);
 assert.equal(u.calls.filter(x=>x.kind==='confirm').length,0);assert.equal(u.xhrSends.length,1);assert.equal(u.clears.length,1);
 assert.equal(u.nodes.get(u.otherId).files[0],u.otherFile);assert.equal((await u.run()).length,0);
 assert.equal(s.counts().recordedUploads,1);assert.equal(s.counts().deleteAttempts,0);assert.equal(u.delays.length,0);
});

test('two selected files stop at first uncertainty and continue only after explicit original confirmation',async()=>{
 const {server:s,upload:u}=createFullPageFixture({uniqueGrants:true});
 const inputs=[[u.firstId,'Driver License / Photo ID'],[u.otherId,'Social Security Card']];
 await assert.rejects(u.c.runBatch(inputs,'Synthetic notes'));
 assert.equal(u.calls.filter(x=>x.kind==='grant').length,1);assert.equal(u.xhrSends.length,1);assert.equal(u.clears.length,0);
 assert.equal(u.nodes.get(u.otherId).files[0],u.otherFile);await assert.rejects(u.c.runBatch(inputs,'Synthetic notes'));
 const snapshot=u.state(),mutations=s.mutations.length;assert.ok(await u.c.window.recoverSensitiveUpload());
 assert.equal(u.state(),snapshot);assert.equal(s.mutations.length,mutations);assert.equal(u.clears.length,1);
 const next=await u.c.runBatch(inputs,'Synthetic notes');assert.equal(next.length,1);assert.equal(next[0].totalCount,2);
 assert.equal(u.calls.filter(x=>x.kind==='grant').length,2);assert.equal(u.calls.filter(x=>x.kind==='finalize').length,2);
 assert.equal(u.calls.filter(x=>x.kind==='confirm').length,1);assert.equal(u.xhrSends.length,2);assert.equal(u.clears.length,2);
 assert.equal(s.counts().recordedUploads,2);assert.equal(s.counts().puts,2);assert.equal(s.counts().copies,2);assert.equal(s.counts().deleteAttempts,0);
 assert.equal((await u.c.runBatch(inputs,'Synthetic notes')).length,0);assert.equal(u.delays.length,0);
});

for(const change of ['capability','gate','generation'])test('in-flight readonly confirmation cannot settle after '+change+' changes',async()=>{
 const {server:s,upload:u}=createFullPageFixture();await assert.rejects(u.run());
 const original=s.routes.confirmPublicIntakeUploadV2;let release,started;
 const entered=new Promise(resolve=>{started=resolve;}),blocked=new Promise(resolve=>{release=resolve;});
 s.routes={...s.routes,confirmPublicIntakeUploadV2:async request=>{const result=await original(request);started();await blocked;return result;}};
 const snapshot=u.state(),mutations=s.mutations.length,confirmation=u.c.window.recoverSensitiveUpload();await entered;
 if(change==='capability')u.c.publicNewHireAccessToken='different-capability';
 if(change==='gate')u.c.PAL_SENSITIVE_UPLOAD_CONFIRMATION_ENABLED=false;
 if(change==='generation')u.c.employeeCenterAuthGeneration++;
 release();assert.equal(await confirmation,undefined);assert.equal(u.clears.length,0);assert.equal(u.nodes.get(u.firstId).files[0],u.firstFile);
 assert.equal(u.state(),snapshot);assert.equal(s.mutations.length,mutations);assert.equal(u.calls.filter(x=>x.kind==='confirm').length,1);
 await assert.rejects(u.run());assert.equal(u.calls.filter(x=>x.kind==='grant').length,1);assert.equal(u.xhrSends.length,1);
});
test('ordinary certification upload and scan preserve sensitive separation beside the enabled candidate',async()=>{
 const {server:s,upload:u,office:o,scan}=createFullPageFixture({loseFirstAck:false,uniqueGrants:true});
 const [payroll]=await u.run();const sensitive=JSON.stringify(s.rows.get('sensitiveIntakeVaults/intake-1'));
 const payrollCount=s.rows.get('newHireIntakes/intake-1').payrollIdUploadCount;
 const cert=await u.c.uploadNewHireFormFile(u.otherId,'OSHA 30 / OSHA 10','certUploads','','Synthetic certification notes');
 assert.equal(cert.status,'quarantined');assert.match(cert.record.path,/\/certUploads\//);assert.notEqual(cert.record.path,payroll.record.path);
 assert.equal(u.calls.filter(x=>x.kind==='confirm').length,0);assert.equal(u.calls.filter(x=>x.kind==='finalize').length,2);
 assert.equal(u.calls.filter(x=>x.kind==='grant').length,2);assert.equal(u.xhrSends.length,2);
 assert.equal(JSON.stringify(s.rows.get('sensitiveIntakeVaults/intake-1')),sensitive);
 assert.equal(s.rows.get('newHireIntakes/intake-1').payrollIdUploadCount,payrollCount);
 assert.equal(s.rows.get('newHireIntakes/intake-1').certFiles.length,1);assert.equal(Object.hasOwn(s.rows.get('newHireIntakes/intake-1'),'payrollIdFiles'),false);
 s.rows.get('users/'+s.identity.uid).sensitiveVaultAccess=false;
 const beforeHeld=s.mutations.length;await o.certification(cert.record.path);
 assert.equal(o.opened.length,0);assert.equal(s.mutations.length,beforeHeld);assert.ok(o.calls.at(-1).error);
 const grant=[...s.rows].find(([path,row])=>path.startsWith('publicIntakeUploadAuthorizations/')&&row.folder==='certUploads');
 assert.deepEqual(await scan(grant[0].split('/')[1]),{code:200,body:{status:'clean'}});
 const beforeAllowed=s.mutations.length;await o.certification(cert.record.path);
 assert.equal(o.calls.at(-1).result.status,'authorized');assert.equal(o.opened.length,1);
 assert.match(o.opened[0][0],/^https:\/\/download.example.invalid\//);assert.match(o.messages.at(-1),/Popup blocked/);
 const audit=s.mutations.slice(beforeAllowed);assert.equal(audit.length,2);
 assert.equal(audit[0].value.reason,'verified-clean-certification');assert.equal(audit[1].path,'sensitiveVaultAuditState/head');
 const beforeDenied=s.mutations.length;await o.certification(payroll.record.path);
 assert.equal(o.opened.length,1);assert.equal(s.mutations.length,beforeDenied);assert.equal(o.calls.at(-1).error.code,'permission-denied');
 assert.equal(s.reviewCounts().approvals,0,'ordinary certification does not create payroll two-person approvals');
 assert.equal(JSON.stringify(s.rows.get('sensitiveIntakeVaults/intake-1')),sensitive);
 assert.equal(s.rows.get('newHireIntakes/intake-1').certFiles[0].malwareScanStatus,'clean');
 assert.equal(s.rows.get('newHireIntakes/intake-1').payrollIdUploadCount,payrollCount);assert.equal(s.counts().deleteAttempts,0);
 assert.equal(s.reviewCounts().approvals,0);assert.equal(u.calls.filter(x=>x.kind==='confirm').length,0);
});

test('ordinary certification page cannot receive a URL after server session revocation during signing',async()=>{
 const {server:s,upload:u,office:o,scan}=createFullPageFixture({loseFirstAck:false});
 const cert=await u.c.uploadNewHireFormFile(u.firstId,'OSHA 30 / OSHA 10','certUploads','','Synthetic certification notes');
 const grant=[...s.rows].find(([path])=>path.startsWith('publicIntakeUploadAuthorizations/'));
 assert.deepEqual(await scan(grant[0].split('/')[1]),{code:200,body:{status:'clean'}});
 s.rows.get('users/'+s.identity.uid).sensitiveVaultAccess=false;
 const sensitive=JSON.stringify(s.rows.get('sensitiveIntakeVaults/intake-1')),before=s.mutations.length;
 s.onSign(()=>{s.users.get(s.identity.uid).tokensValidAfterTime=new Date(Date.now()+3000).toISOString();});
 await o.certification(cert.record.path);
 assert.equal(s.reviewCounts().downloads,1,'synthetic signer ran, but its URL must not escape');
 assert.equal(o.calls.at(-1).error.code,'unavailable');assert.equal(Object.hasOwn(o.calls.at(-1),'result'),false);
 assert.equal(o.opened.length,0);assert.equal(s.mutations.length,before);assert.equal(s.reviewCounts().approvals,0);
 assert.equal(JSON.stringify(s.rows.get('sensitiveIntakeVaults/intake-1')),sensitive);assert.equal(s.counts().deleteAttempts,0);
 assert.match(o.messages.at(-1),/remains protected/);
});
