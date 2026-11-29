import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createSensitiveApprovalRecovery} from '../assets/js/security/sensitive-approval-recovery.js';
const {createSensitiveDocumentJourney}=await import('data:text/javascript;base64,'+Buffer.from(fs.readFileSync(new URL('../assets/js/security/sensitive-document-journey.js',import.meta.url))).toString('base64'));
const path='quarantine/newHireIntakes/intake-1/payrollIdUploads/file-1.pdf';
const response=state=>({status:'observed',approvalId:'approval-1',state,downloadAuthorized:false,deliveryConfirmed:false});
function fixture(){
  const state={uid:'office:1',projectId:'pal-safety-hub-staging',intakeId:'intake-1',purpose:'Synthetic review purpose',generation:0};
  let next=async()=>response('pending');const calls=[],published=[];
  const captureContext=()=>{const saved={...state};return {...Object.fromEntries(['uid','projectId','intakeId','purpose'].map(k=>[k,saved[k]])),current:()=>Object.keys(saved).every(k=>state[k]===saved[k])};};
  const controller=createSensitiveApprovalRecovery({captureContext,inspect:async(data,live)=>{assert.equal(live(),true);calls.push(data);return next(data,live);},publish:r=>published.push(r)});
  const remember=()=>controller.acknowledge(controller.begin(path),{status:'approval-required',approvalId:'approval-1'});
  return {controller,state,calls,published,remember,captureContext,set:fn=>next=fn};
}
test('construction and pending acknowledgement perform no inspection; every observed state is explicitly requested and never authorizes delivery',async()=>{
  const f=fixture();assert.equal(f.calls.length,0);assert.equal(f.remember(),true);assert.equal(f.calls.length,0);
  for(const state of ['pending','approved','consumed','expired']){f.set(async()=>response(state));const r=await f.controller.recover();assert.equal(r.state,state);assert.equal(r.downloadAuthorized,false);assert.equal(r.deliveryConfirmed,false);}
  assert.equal(f.calls.length,4);assert.deepEqual(f.calls[0],{approvalId:'approval-1',intakeId:'intake-1',path,purpose:f.state.purpose});
  assert.doesNotMatch(JSON.stringify(f.published),/approval-1|office:1|quarantine\//);
});
test('missing or forged ticket/approval does not issue a query or invent an ID',async()=>{
  const f=fixture();assert.equal(f.controller.acknowledge({}, {status:'approval-required',approvalId:'approval-1'}),false);
  assert.equal((await f.controller.recover()).phase,'unconfirmed');assert.equal(f.calls.length,0);
  const ticket=f.controller.begin(path);assert.equal(f.controller.acknowledge(ticket,{status:'approval-required',approvalId:'bad\n'}),false);
  await f.controller.recover();assert.equal(f.calls.length,0);
});
test('every account/project/intake/purpose switch and Auth epoch change invalidates known recovery',async()=>{
  for(const key of ['uid','projectId','intakeId','purpose','generation']){const f=fixture();f.remember();f.state[key]=key==='generation'?1:'different';await f.controller.recover();assert.equal(f.calls.length,0,key);}
  const f=fixture();f.remember();f.controller.clear();await f.controller.recover();assert.equal(f.calls.length,0);
});
test('late acknowledgement and A-B-A context change never retain a stale approval',async()=>{
  const f=fixture(),ticket=f.controller.begin(path);f.state.uid='other';f.state.generation++;f.state.uid='office:1';
  assert.equal(f.controller.acknowledge(ticket,{status:'approval-required',approvalId:'approval-1'}),false);await f.controller.recover();assert.equal(f.calls.length,0);
});
test('repeated in-flight recovery clicks make exactly one audited call; late context replies never publish',async()=>{
  const f=fixture();f.remember();let resolve;f.set(()=>new Promise(r=>resolve=r));const p=f.controller.recover();await f.controller.recover();assert.equal(f.calls.length,1);
  f.state.generation++;resolve(response('approved'));await p;assert.equal(f.published.length,0);
});
test('clear while pending invalidates the result and does not start another automatic inspection',async()=>{
  const f=fixture();f.remember();let resolve;f.set(()=>new Promise(r=>resolve=r));const p=f.controller.recover();f.controller.clear();resolve(response('consumed'));await p;
  assert.equal(f.published.length,0);assert.equal(f.calls.length,1);
});
test('lost acknowledgement preserves a known ID for explicit inspection without resend',async()=>{
  const f=fixture();f.remember();f.controller.begin(path);f.set(async()=>{throw Error('PRIVATE response lost');});
  assert.equal((await f.controller.recover()).phase,'unconfirmed');assert.equal(f.calls.length,1);
  f.set(async()=>response('consumed'));assert.equal((await f.controller.recover()).state,'consumed');assert.equal(f.calls.length,2);assert.doesNotMatch(JSON.stringify(f.published),/PRIVATE/);
});
test('unknown extra fields, getters, wrong IDs and authorization/delivery claims fail closed',async()=>{
  let getter=0;const getterValue=response('pending');Object.defineProperty(getterValue,'state',{enumerable:true,get(){getter++;return 'approved';}});
  const bad=[{...response('approved'),url:'https://private.invalid'}, {...response('pending'),approvalId:'other'}, {...response('pending'),downloadAuthorized:true}, {...response('pending'),deliveryConfirmed:true},response('unknown'),getterValue];
  for(const value of bad){const f=fixture();f.remember();f.set(async()=>value);assert.equal((await f.controller.recover()).phase,'unconfirmed');assert.equal(f.calls.length,1);}
  assert.equal(getter,0);
});
test('malformed path and switched object discard remembered ID rather than reusing it',async()=>{
  const f=fixture();f.remember();assert.equal(f.controller.begin('quarantine/newHireIntakes/other/payrollIdUploads/file.pdf'),null);await f.controller.recover();assert.equal(f.calls.length,0);
  f.remember();f.controller.begin(path.replace('file-1','file-2'));await f.controller.recover();assert.equal(f.calls.length,0);
});
test('journey connects acknowledged pending result to explicit recovery without arming download from an approved observation',async()=>{
  const f=fixture();let downloads=0,cleared=0;
  const journey=createSensitiveDocumentJourney({captureUploadContext:()=>({current:()=>true}),captureReviewContext:f.captureContext,upload:async()=>{},loadStatus:async()=>({status:'loaded',files:[{path,malwareScanStatus:'clean'}]}),loadApprovals:async()=>({status:'loaded',approvals:[]}),approve:async()=>{},requestDownload:async()=>{downloads++;return {status:'approval-required',approvalId:'approval-1'};},requestReview:async()=>{},publish:()=>{},approvalRecovery:f.controller});
  await journey.loadStatus();await journey.requestDownload(encodeURIComponent(path));assert.equal(downloads,1);assert.equal(f.calls.length,0);
  f.set(async()=>response('approved'));assert.equal((await journey.recoverApproval()).state,'approved');await journey.requestDownload(encodeURIComponent(path));assert.equal(downloads,1);
  journey.clear();await journey.recoverApproval();assert.equal(f.calls.length,1);
});

test('SDK port is inert and guards reentrant account changes at every dispatch boundary',async()=>{
  const {createSensitiveApprovalRecoverySdkPort}=await import('../assets/js/security/sensitive-approval-recovery.js');
  for(const stage of ['getFunctions','httpsCallable','reply','none']){
    let live=true,calls=0;const app={options:{projectId:'pal-safety-hub-staging'}};
    const port=createSensitiveApprovalRecoverySdkPort({app,readActivationMode:()=> 'enabled',getFunctions(a,region){assert.equal(a,app);assert.equal(region,'us-central1');if(stage==='getFunctions')live=false;return {};},httpsCallable(_f,name){assert.equal(name,'inspectSensitiveDownloadApprovalV1');if(stage==='httpsCallable')live=false;return async()=>{calls++;if(stage==='reply')live=false;return {data:response('pending')};};}});
    assert.equal(calls,0);if(stage==='none')assert.deepEqual(await port({},()=>live),response('pending'));else await assert.rejects(port({},()=>live));assert.equal(calls,['reply','none'].includes(stage)?1:0);
  }
});
test('disabled or wrong-project SDK adapter refuses before constructing callable',async()=>{
  const {createSensitiveApprovalRecoverySdkPort}=await import('../assets/js/security/sensitive-approval-recovery.js');
  for(const [project,mode]of [['pal-safety-hub','enabled'],['pal-safety-hub-staging','disabled']]){
    let calls=0;const port=createSensitiveApprovalRecoverySdkPort({app:{options:{projectId:project}},readActivationMode:()=>mode,getFunctions:()=>{calls++;},httpsCallable:()=>{calls++;}});
    await assert.rejects(port({},()=>true));assert.equal(calls,0);
  }
});
test('explicit invalidation retires an in-flight observation while preserving known receipt for later deliberate inspection',async()=>{
  const f=fixture();f.remember();let resolve;f.set(()=>new Promise(r=>resolve=r));const p=f.controller.recover();f.controller.invalidate();resolve(response('approved'));await p;assert.equal(f.published.length,0);
  f.set(async()=>response('consumed'));assert.equal((await f.controller.recover()).state,'consumed');
});

test('browser recovery composes with current inactive lock host, preserves approvals and exposes only exact audited observation',async()=>{
  const {buildDocumentDownloadLockSource}=await import('../tools/package6-document-download-lock-source.mjs');
  const {loadDocumentHost}=await import('./helpers/package6-document-server-fixture.mjs');
  const {createDocumentReviewFixture}=await import('./helpers/package6-document-review-fixture.mjs');
  let server,sequence=0;const versions=new Map();
  server=createDocumentReviewFixture({writeObserver:{before(){},after(_receipt,changes){for(const row of changes)versions.set(row.path,new server.options.Timestamp(Date.now()+ ++sequence));}}});
  const collection=server.db.collection.bind(server.db);
  server.db.collection=name=>{const raw=collection(name);return {...raw,doc(id){const ref=raw.doc(id);return {...ref,async get(){const snap=await ref.get();return {...snap,ref:{path:ref.path},updateTime:versions.get(ref.path),data:()=>snap.exists?{...snap.data()}:undefined};}};}};};
  server.routes=loadDocumentHost(buildDocumentDownloadLockSource())(server.options);
  const grant=await server.routes.createPublicIntakeUploadV2({data:{...server.request.data,folder:'payrollIdUploads',name:'synthetic.pdf',type:'Social Security Card',contentType:'application/pdf',size:9}});
  await server.put(grant.uploadUrl,Buffer.from('%PDF-test'),'application/pdf');
  await server.routes.finalizePublicIntakeUploadV2({data:{...server.request.data,authorizationId:grant.authorizationId,grantToken:grant.grantToken}});
  assert.equal((await server.scan(grant.authorizationId)).body.status,'clean');
  const auth=server.reviewerAuth(),purpose='Synthetic browser recovery composition';
  const pending=await server.routes.requestSensitiveIntakeDownloadV1({auth,data:{intakeId:server.intakeId,path:grant.path,purpose}});
  const published=[];const controller=createSensitiveApprovalRecovery({captureContext:()=>({uid:auth.uid,projectId:'pal-safety-hub-staging',intakeId:server.intakeId,purpose,current:()=>true}),inspect:data=>server.routes.inspectSensitiveDownloadApprovalV1({auth,data}),publish:r=>published.push(r)});
  assert.equal(controller.acknowledge(controller.begin(grant.path),{status:pending.status,approvalId:pending.approvalId}),true);
  for(const state of ['pending','approved']){
    if(state==='approved')await server.routes.approveSensitiveIntakeDownloadV1({auth:server.adminAuth(),data:{approvalId:pending.approvalId}});
    const before=server.mutations.length,row=JSON.stringify(server.rows.get('sensitiveDownloadApprovals/'+pending.approvalId)),objects=server.objectEntries(),counts=server.reviewCounts();
    assert.equal((await controller.recover()).state,state);
    const writes=server.mutations.slice(before);assert.equal(writes.length,2);assert.equal(writes.filter(r=>r.path.startsWith('sensitiveVaultAuditEvents/')).length,1);assert.equal(writes.filter(r=>r.path==='sensitiveVaultAuditState/head').length,1);
    assert.equal(JSON.stringify(server.rows.get('sensitiveDownloadApprovals/'+pending.approvalId)),row);assert.deepEqual(server.objectEntries(),objects);assert.deepEqual(server.reviewCounts(),counts);
  }
  assert.equal(server.counts().deleteAttempts,0);assert.equal(published.length,2);assert.ok(published.every(r=>r.downloadAuthorized===false&&r.deliveryConfirmed===false));
});

test('journey preserves known approval through a lost download acknowledgement and only explicitly inspects consumption',async()=>{
  const f=fixture();let downloads=0;
  const journey=createSensitiveDocumentJourney({captureUploadContext:()=>({current:()=>true}),captureReviewContext:f.captureContext,upload:async()=>{},loadStatus:async()=>({status:'loaded',files:[{path,malwareScanStatus:'clean'}]}),loadApprovals:async()=>({status:'loaded',approvals:[]}),approve:async()=>{},requestDownload:async()=>{if(++downloads===1)return {status:'approval-required',approvalId:'approval-1'};throw Error('PRIVATE lost consumption acknowledgement');},requestReview:async()=>{},publish:()=>{},approvalRecovery:f.controller});
  await journey.loadStatus();await journey.requestDownload(encodeURIComponent(path));await journey.loadStatus();await journey.requestDownload(encodeURIComponent(path));
  assert.equal(downloads,2);assert.equal(f.calls.length,0);f.set(async()=>response('consumed'));assert.equal((await journey.recoverApproval()).state,'consumed');assert.equal(f.calls.length,1);assert.equal(downloads,2);
});
