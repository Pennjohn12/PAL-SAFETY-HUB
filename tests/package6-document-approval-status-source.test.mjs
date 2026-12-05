// Actual generated successor and existing policies, memory ports only.
// No SDK, native Timestamp/service, browser, transport or runtime qualification.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {buildDocumentApprovalStatusSource} from '../tools/package6-document-approval-status-source.mjs';
import {buildDocumentRecoverySource} from '../tools/package6-document-recovery-source.mjs';
import {loadDocumentHost,createDocumentServerFixture} from './helpers/package6-document-server-fixture.mjs';
import {createDocumentReviewFixture} from './helpers/package6-document-review-fixture.mjs';
const bundle=buildDocumentApprovalStatusSource(),route='inspectSensitiveDownloadApprovalV1';
const sha=x=>createHash('sha256').update(x).digest('hex');
const purpose='Synthetic approval outcome reconciliation';
const audit=changes=>changes.some(row=>row.path.startsWith('sensitiveVaultAuditEvents/'));
const consume=changes=>changes.some(row=>row.kind==='direct-update'&&row.path.startsWith('sensitiveDownloadApprovals/'));
const denied=promise=>assert.rejects(promise,error=>error.code==='permission-denied'&&error.message==='The protected approval status remains unconfirmed.');
function fixture(){
  let f,sequence=0,beforeHook=()=>{},afterHook=()=>{},readHook=()=>{};
  const versions=new Map();
  f=createDocumentReviewFixture({writeObserver:{
    before:changes=>beforeHook(changes),
    after(_receipt,changes){for(const row of changes)versions.set(row.path,new f.options.Timestamp(Date.now()+ ++sequence));afterHook(changes);}
  }});
  const collection=f.db.collection.bind(f.db);
  f.db.collection=name=>{const raw=collection(name);return {...raw,doc(id){const ref=raw.doc(id);return {...ref,async get(){
    const snap=await ref.get();const data=snap.exists?{...snap.data()}:undefined;
    const result={...snap,ref:{path:ref.path},updateTime:versions.get(ref.path),data:()=>data};
    readHook(ref.path,result);return result;
  }};}};};
  f.routes=loadDocumentHost(bundle)(f.options);
  return {...f,versions,setBefore:fn=>beforeHook=fn,setAfter:fn=>afterHook=fn,setRead:fn=>readHook=fn,
    request:path=>f.routes.requestSensitiveIntakeDownloadV1({auth:f.reviewerAuth(),data:{intakeId:f.intakeId,path,purpose}}),
    inspect:(data,auth=f.reviewerAuth())=>f.routes[route]({auth,data}),
    originalRequest:f.request};
}
async function prepared(state='pending'){
  const f=fixture();const grant=await f.routes.createPublicIntakeUploadV2({data:{...f.originalRequest.data,folder:'payrollIdUploads',name:'synthetic.pdf',
    type:'Social Security Card',contentType:'application/pdf',size:9}});
  await f.put(grant.uploadUrl,Buffer.from('%PDF-test'),'application/pdf');
  await f.routes.finalizePublicIntakeUploadV2({data:{...f.originalRequest.data,authorizationId:grant.authorizationId,grantToken:grant.grantToken}});
  assert.deepEqual(await f.scan(grant.authorizationId),{code:200,body:{status:'clean'}});
  const pending=await f.request(grant.path),approvalPath='sensitiveDownloadApprovals/'+pending.approvalId;
  const data={approvalId:pending.approvalId,intakeId:f.intakeId,path:grant.path,purpose};
  if(state!=='pending'&&state!=='expired')await f.routes.approveSensitiveIntakeDownloadV1({auth:f.adminAuth(),data:{approvalId:pending.approvalId}});
  if(state==='consumed')assert.equal((await f.request(grant.path)).status,'authorized');
  if(state==='expired'){
    const now=Date.now();
    f.rows.get(approvalPath).createdAt=f.options.Timestamp.fromMillis(now-2000);
    f.rows.get(approvalPath).expiresAt=f.options.Timestamp.fromMillis(now-1000);
  }
  return {f,data,approvalPath};
}
function snapshot(f,path){return {writes:f.mutations.length,row:JSON.stringify(f.rows.get(path)),objects:f.objectEntries(),counts:f.reviewCounts(),reads:f.calls.length};}
function effects(f,path,before,writes=2){
  const mutations=f.mutations.slice(before.writes);assert.equal(mutations.length,writes);
  assert.equal(mutations.filter(row=>row.path.startsWith('sensitiveVaultAuditEvents/')).length,writes/2);
  assert.equal(mutations.filter(row=>row.path==='sensitiveVaultAuditState/head').length,writes/2);
  assert.equal(JSON.stringify(f.rows.get(path)),before.row);assert.deepEqual(f.objectEntries(),before.objects);
  assert.deepEqual(f.reviewCounts(),before.counts);assert.equal(f.counts().deleteAttempts,0);
  assert.doesNotMatch(JSON.stringify(mutations),/PRIVATE|https:\/\/|grantToken/);
  return mutations;
}

test('successor preserves every predecessor route and byte except the added vault handler and renamed entry',()=>{
  const prior=buildDocumentRecoverySource();assert.equal(sha(JSON.stringify(prior)),bundle.manifest.priorBundleSha256);
  assert.equal(bundle.manifest.files.length,45);assert.equal(bundle.manifest.routes.length,13);
  for(const [name,source]of Object.entries(prior.files))if(name!==prior.manifest.entry&&name!=='functions-public-intake/sensitive-vault-routes-candidate.js')assert.equal(bundle.files[name],source);
  assert.equal(bundle.files[bundle.manifest.entry],prior.files[prior.manifest.entry]);
  for(const row of bundle.manifest.files)assert.equal(sha(bundle.files[row.path]),row.sha256);
  assert.equal(bundle.manifest.executionReady,false);assert.equal(bundle.manifest.inspection.readOnly,false);
  assert.throws(()=>buildDocumentApprovalStatusSource(()=>({...prior,changed:true})),/SOURCE_DENIED/);
  const f=createDocumentServerFixture(),routes=loadDocumentHost(bundle)(f.options);
  assert.equal(typeof routes[route],'function');assert.ok(Object.keys(routes).includes('confirmPublicIntakeUploadV2'));
  const index=Object.keys(routes).indexOf(route);assert.deepEqual(f.registered[index].config,{region:'us-central1',cors:true,timeoutSeconds:30,memory:'256MiB',maxInstances:10,serviceAccount:f.options.serviceAccount});
});
test('disabled successor rejects before touching caller data or providers',async()=>{
  const f=createDocumentServerFixture(),routes=loadDocumentHost(bundle)(f.options);let touched=0;
  await assert.rejects(routes[route]({get auth(){touched++;throw Error('PRIVATE');},get data(){touched++;throw Error('PRIVATE');}}),{code:'failed-precondition'});
  assert.equal(touched,0);assert.equal(f.calls.length,0);assert.equal(f.mutations.length,0);
});
for(const state of ['pending','approved','consumed','expired'])test(`explicit ${state} observation returns only minimal state with two audit writes and no download authority`,async()=>{
  const {f,data,approvalPath}=await prepared(state),before=snapshot(f,approvalPath);
  const result=await f.inspect(data);assert.deepEqual(result,{status:'observed',approvalId:data.approvalId,state,downloadAuthorized:false,deliveryConfirmed:false});
  assert.ok(Object.isFrozen(result));assert.doesNotMatch(JSON.stringify(result),/requester|approver|path|purpose|email|https:|version/);
  const writes=effects(f,approvalPath,before),event=writes.find(row=>row.path.startsWith('sensitiveVaultAuditEvents/')).value;
  assert.equal(event.action,'approval-queue');assert.equal(event.correlationId,data.approvalId);assert.equal(event.objectPath,data.path);
  assert.match(event.reason,new RegExp('^approval-status:'+state+':[a-f0-9]{64}$'));
  assert.equal(f.calls.slice(before.reads).filter(row=>row[0]==='read'&&row[1]===approvalPath).length,2);
});
test('current independent Admin may inspect an exact approval but wrong context and unentitled actors get no audit or status',async()=>{
  const {f,data,approvalPath}=await prepared();let before=snapshot(f,approvalPath);
  assert.equal((await f.inspect(data,f.adminAuth())).state,'pending');effects(f,approvalPath,before);
  for(const delta of [{approvalId:'missing'},{intakeId:'other'},{path:data.path.replace(/\.pdf$/,'.png')}]){
    before=snapshot(f,approvalPath);await denied(f.inspect({...data,...delta}));effects(f,approvalPath,before,0);
  }
  for(const auth of [f.employeeAuth(),{...f.reviewerAuth(),token:{...f.reviewerAuth().token,firebase:{}}}]){
    before=snapshot(f,approvalPath);await denied(f.inspect(data,auth));effects(f,approvalPath,before,0);
  }
  // A different entitled Office user still cannot inspect another user's row.
  const adminProfile=f.rows.get('users/'+f.adminAuth().uid);adminProfile.role='office';adminProfile.accessLevel='office';
  before=snapshot(f,approvalPath);await denied(f.inspect(data,f.adminAuth()));effects(f,approvalPath,before,0);
});
test('request descriptors, Timestamp types and exact snapshot path/version fail closed without inspection writes',async()=>{
  const {f,data,approvalPath}=await prepared();let touched=0;
  const bad={...data};Object.defineProperty(bad,'path',{get(){touched++;return data.path;}});
  let before=snapshot(f,approvalPath);await denied(f.inspect(bad));effects(f,approvalPath,before,0);assert.equal(touched,0);
  for(const patch of [{updateTime:{seconds:1,nanoseconds:0}},{updateTime:undefined},{ref:{path:'sensitiveDownloadApprovals/other'}}]){
    f.setRead((path,snap)=>{if(path===approvalPath)Object.assign(snap,patch);});before=snapshot(f,approvalPath);await denied(f.inspect(data));effects(f,approvalPath,before,0);
  }
  f.setRead(()=>{});f.rows.get(approvalPath).state='unexpected';before=snapshot(f,approvalPath);await denied(f.inspect(data));effects(f,approvalPath,before,0);
});
test('status recovery accepts the same colon-containing identity grammar as the existing authorizer',async()=>{
  const {f,data,approvalPath}=await prepared('approved');
  Object.assign(f.rows.get(approvalPath),{requesterUid:'synthetic:requester',approverUid:'synthetic:approver'});
  const before=snapshot(f,approvalPath);
  assert.equal((await f.inspect(data,f.adminAuth())).state,'approved');effects(f,approvalPath,before);
});
for(const phase of ['before','after'])test(`inspection audit ${phase}-commit failure withholds status without retry`,async()=>{
  const {f,data,approvalPath}=await prepared('approved'),before=snapshot(f,approvalPath);let attempts=0;
  f.setBefore(changes=>{if(audit(changes)){attempts++;if(phase==='before')throw Error('PRIVATE failed audit');}});
  f.setAfter(changes=>{if(audit(changes)&&phase==='after')throw Error('PRIVATE lost audit acknowledgement');});
  await denied(f.inspect(data));effects(f,approvalPath,before,phase==='before'?0:2);assert.equal(attempts,1);
});
test('same-millisecond version change across the audit cannot pass as a stable observation',async()=>{
  const {f,data,approvalPath}=await prepared('approved'),before=snapshot(f,approvalPath);
  f.setAfter(changes=>{if(audit(changes)){const old=f.versions.get(approvalPath),next=new f.options.Timestamp(old.toMillis());next.nanoseconds=old.nanoseconds+1;f.versions.set(approvalPath,next);}});
  await denied(f.inspect(data));effects(f,approvalPath,before);
});
test('authority loss after either approval read or the audit denies status and retains exactly the writes already committed',async()=>{
  for(const phase of ['read','audit','confirmation']){const {f,data,approvalPath}=await prepared(),before=snapshot(f,approvalPath);
    const revoke=()=>{f.users.get(f.identity.uid).disabled=true;};
    let reads=0;
    if(phase!=='audit')f.setRead(path=>{if(path===approvalPath&&++reads===(phase==='read'?1:2))revoke();});else f.setAfter(changes=>{if(audit(changes))revoke();});
    await denied(f.inspect(data));effects(f,approvalPath,before,phase==='read'?0:2);
  }
});
for(const phase of ['before','after'])test(`failed consumption ${phase} commit is explicitly distinguished without repeating the download`,async()=>{
  const {f,data,approvalPath}=await prepared('approved');let failed=0;
  const hook=changes=>{if(consume(changes)){failed++;throw Error('PRIVATE consumption reply');}};
  if(phase==='before')f.setBefore(hook);else f.setAfter(hook);
  await assert.rejects(f.request(data.path),{code:'permission-denied'});assert.equal(failed,1);
  f.setBefore(()=>{});f.setAfter(()=>{});const before=snapshot(f,approvalPath);
  assert.deepEqual(await f.inspect(data),{status:'observed',approvalId:data.approvalId,state:phase==='before'?'approved':'consumed',downloadAuthorized:false,deliveryConfirmed:false});
  effects(f,approvalPath,before);assert.equal(f.reviewCounts().downloads,1);
});
