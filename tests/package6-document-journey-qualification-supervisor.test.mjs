import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {createDocumentJourneyQualificationSupervisor} from '../tools/package6-document-journey-qualification-supervisor.mjs';
import {LOCK_RUNTIME_BUNDLE} from '../tools/package6-document-lock-runtime-source.mjs';
import {QUALIFICATION_EMPTY_COLLECTIONS,QUALIFICATION_EFFECT_KEYS} from '../tools/package6-document-journey-qualification-budget.mjs';
const scope={owner:'p6document-'+'e'.repeat(32),bundleSha256:LOCK_RUNTIME_BUNDLE,officeUid:'office-user',adminUid:'admin-user',employeeUid:'employee-user',backendId:'memory:qualification'};
const uids=[scope.officeUid,scope.adminUid,scope.employeeUid];
// Reuse only the pinned construction of the CURRENT host/provider assembly.
// Never import that test module or replay its unrelated tests.
const parent=new URL('./package6-document-lock-runtime-source.test.mjs',import.meta.url),text=fs.readFileSync(parent,'utf8');
assert.equal(createHash('sha256').update(text).digest('hex'),'39b20da989e03e12b445b768069e695c99fbc544c7b8987f2a723f38e8ac5d10');
const prefix=text.slice(0,text.indexOf("test('same-version assembly"));
const start=text.indexOf('  // Reuse the existing fixture construction'),end=text.indexOf('  const x=await fixture()');
assert.ok(start>0&&end>start);
let construction=prefix+'\nexport async function getFixture(){\n'+text.slice(start,end)+'\nreturn fixture;\n}';
construction=construction.replaceAll(',import.meta.url);',','+JSON.stringify(parent.href)+');').replace(/from '([^']+)'/g,(m,s)=>s.startsWith('.')?`from '${new URL(s,parent).href}'`:m);
const {getFixture}=await import('data:text/javascript;base64,'+Buffer.from(construction).toString('base64'));
const fixture=await getFixture();
function auxiliaryModel(backendId){
 const profiles=new Map(),auth=new Map();let probes=0;
 return {profiles,auth,async isolation(){
  assert.equal(profiles.size,0);assert.equal(auth.size,0);
  return {mode:'synthetic-memory',backendId,routeBackendId:backendId,exclusive:true,emptyCollections:[...QUALIFICATION_EMPTY_COLLECTIONS],absentProfiles:uids.map(id=>'users/'+id),authUsersAbsent:[...uids]};
 },async auxiliary(name){
  const row=Object.fromEntries(QUALIFICATION_EFFECT_KEYS.map(k=>[k,0]));
  row.profilePaths=[];row.authUids=[];row.roles=[];
  if(name.startsWith('SETUP_')){const i=['SETUP_OFFICE','SETUP_ADMIN','SETUP_EMPLOYEE'].indexOf(name),uid=uids[i],role=['Office','Admin','Employee'][i];assert.ok(!profiles.has(uid)&&!auth.has(uid));profiles.set(uid,{role});auth.set(uid,{disabled:false});row.profileWrites=1;row.authCreates=1;row.outcome='created';row.profilePaths=['users/'+uid];row.authUids=[uid];row.roles=[role];}
  else {probes++;row.outcome='permission-denied';}
  return row;
 },diagnostic:()=>({probes})};
}
let sequence=0;
function setup(change=p=>p,backendId='memory:qualification-'+(++sequence)){
 const aux=auxiliaryModel(backendId);let x,grant,pending,closeCalls=0,stageCalls=0,time=1000,current=true;
 const purpose='Synthetic payroll identity review';
 const ports={isolation:aux.isolation,auxiliary:aux.auxiliary,
  async prepareCanonical(){x=await fixture();},
  async stage(name){
   stageCalls++;const {f,plan}=x,h=x.history.length,t=x.transactions.length,o=f.objectEntries().length;
   const status=()=>f.routes.getSensitiveIntakeVaultV1({auth:f.reviewerAuth(),data:{intakeId:plan.intakeId,purpose}});
   const queue=()=>f.routes.listSensitiveVaultApprovalsV1({auth:f.adminAuth(),data:{purpose}});
   const request=()=>f.routes.requestSensitiveIntakeDownloadV1({auth:f.reviewerAuth(),data:{intakeId:plan.intakeId,path:grant.path,purpose}});
   let outcome;
   switch(name){
    case 'ISSUE':grant=await x.issue();assert.ok(grant.authorizationId);outcome='issued';break;
    case 'PUT':await f.put(grant.uploadUrl,Buffer.from('%PDF-test'),'application/pdf');outcome='uploaded';break;
    case 'FINALIZE':case 'FINALIZE_REPLAY':{const r=await f.routes.finalizePublicIntakeUploadV2({data:{...f.request.data,authorizationId:grant.authorizationId,grantToken:grant.grantToken}});assert.equal(r.status,'quarantined');assert.equal(r.record.path,grant.path);if(name==='FINALIZE_REPLAY')assert.equal(r.replayed,true);outcome=name==='FINALIZE'?'finalized':'replayed';break;}
    case 'STATUS_HELD':case 'STATUS_CLEAN':case 'REQUESTER_STATUS_REFRESH':{const r=await status();assert.equal(r.vault.payrollIdFiles.length,1);const file=r.vault.payrollIdFiles[0];assert.equal(file.path,grant.path);assert.equal(file.malwareScanStatus,name==='STATUS_HELD'?'pending':'clean');assert.equal(file.downloadable,false);outcome=file.malwareScanStatus==='pending'?'held':'clean';break;}
    case 'SCAN':{const r=await x.scan(grant.authorizationId);assert.deepEqual(r,{code:200,body:{status:'clean'}});outcome=r.body.status;break;}
    case 'REQUEST_APPROVAL':pending=await request();outcome=pending.status;break;
    case 'ADMIN_QUEUE':{const r=await queue();assert.equal(r.approvals.length,1);assert.equal(r.approvals[0].id,pending.approvalId);assert.equal(r.approvals[0].path,grant.path);outcome=f.rows.get('sensitiveDownloadApprovals/'+r.approvals[0].id).state;break;}
    case 'APPROVE':outcome=(await f.routes.approveSensitiveIntakeDownloadV1({auth:f.adminAuth(),data:{approvalId:pending.approvalId}})).status;break;
    case 'ADMIN_QUEUE_REFRESH':{const r=await queue();assert.deepEqual(r.approvals,[]);outcome='empty';break;}
    case 'DOWNLOAD':outcome=(await request()).status;break;
    default:throw Error('unknown stage');
   }
   const changes=x.history.slice(h).flat(),collections={};for(const c of changes){const key=c.path.split('/')[0];collections[key]=(collections[key]??0)+1;}
   return {row:{name,writes:changes.length,collections,transactionWrites:x.transactions.slice(t).map(v=>v.pending.length),objectDelta:f.objectEntries().length-o},outcome};
  },
  async validateCanonical(){await x.ledger.validate();const d=x.ledger.diagnostic();return {seedWrites:d.seedWrites,applicationWrites:d.applicationWrites,trackedPaths:d.trackedPaths,auditPaths:d.auditPaths,objects:x.f.objectEntries().length,pending:d.pending,deleteAttempts:x.f.counts().deleteAttempts};},
  async close(){closeCalls++;if(x){x.close();assert.equal(x.journal.diagnostic().closed,true);assert.equal(x.binding.diagnostic().closed,true);assert.equal(x.assembly.diagnostic().closed,true);}return {closed:true,pending:0};}
 };
 const overridden=change(ports)??ports;
 const owner=createDocumentJourneyQualificationSupervisor({scope:{...scope,backendId},ports:overridden,startedAtMs:1000,notAfterMs:4000,now:()=>time,assertScope:()=>current});
 return {owner,ports,aux,get x(){return x;},expire(){time=5000;},revoke(){current=false;},counts:()=>({closeCalls,stageCalls})};
}
test('owner checks every current-lock canonical stage, modeled setup/denials and closes without deleting',async()=>{
 const s=setup(p=>p),result=await s.owner.run();assert.equal(result.stages,13);assert.equal(result.canonical.applicationWrites,31);assert.equal(result.auxiliary.completed,6);assert.equal(s.aux.diagnostic().probes,3);
 assert.equal(result.nativeQualified,false);assert.equal(result.executionReady,false);assert.equal(result.cleanupReady,false);assert.equal(s.owner.diagnostic().phase,'COMPLETE');assert.deepEqual(s.counts(),{closeCalls:1,stageCalls:13});
 await assert.rejects(s.owner.run());assert.deepEqual(s.counts(),{closeCalls:1,stageCalls:13});
});
test('unexpected stage effect stops immediately and preserves prior state with no retries',async()=>{
 const s=setup(p=>({...p,stage:async name=>{const r=await p.stage(name);r.row.writes++;return r;}}));await assert.rejects(s.owner.run());assert.equal(s.counts().stageCalls,1);assert.equal(s.counts().closeCalls,1);assert.equal(s.x.f.counts().deleteAttempts,0);assert.equal(s.owner.diagnostic().primary,'STAGE_RECEIPT');
});
test('expired scope before preparation still closes once without any stage',async()=>{const s=setup(p=>p);s.expire();await assert.rejects(s.owner.run());assert.deepEqual(s.counts(),{closeCalls:1,stageCalls:0});});
test('duplicate poisoning across await cannot advance or close under pending work',async()=>{
 let release,entered;const gate=new Promise(r=>release=r),ready=new Promise(r=>entered=r);
 const s=setup(p=>({...p,isolation:async()=>{entered();await gate;return p.isolation();}}));const running=s.owner.run();await ready;await assert.rejects(s.owner.run());assert.equal(s.counts().closeCalls,0);release();await assert.rejects(running);assert.deepEqual(s.counts(),{closeCalls:1,stageCalls:0});
});
test('partial preparation failure and uncertain closure cannot earn completion',async()=>{
 const s=setup(p=>({...p,prepareCanonical:async()=>{await p.prepareCanonical();throw Error('partial');},close:async()=>{await p.close();return {closed:true,pending:1};}}));await assert.rejects(s.owner.run());assert.equal(s.owner.diagnostic().closureVerified,false);assert.deepEqual(s.counts(),{closeCalls:1,stageCalls:0});assert.equal(s.x.f.counts().deleteAttempts,0);
});
test('receipt accessors and proxies are not invoked',async()=>{
 let touches=0;const s=setup(p=>({...p,stage:async name=>{const r=await p.stage(name);r.row.transactionWrites=new Proxy([],{get(){touches++;throw Error('trap');}});return r;}}));await assert.rejects(s.owner.run());assert.equal(touches,0);assert.equal(s.counts().closeCalls,1);
});
test('a fresh owner cannot recycle a consumed modeled backend',async()=>{
 const first=setup(p=>p,'memory:one-use-backend');first.expire();await assert.rejects(first.owner.run());
 const second=setup(p=>p,'memory:one-use-backend');await assert.rejects(second.owner.run());assert.equal(second.owner.diagnostic().primary,'BACKEND_REUSE');assert.deepEqual(second.counts(),{closeCalls:0,stageCalls:0});
});
test('scope revocation after a pending port prevents canonical preparation',async()=>{
 let s;s=setup(p=>({...p,isolation:async()=>{const evidence=await p.isolation();s.revoke();return evidence;}}));await assert.rejects(s.owner.run());assert.equal(s.owner.diagnostic().primary,'SCOPE');assert.deepEqual(s.counts(),{closeCalls:1,stageCalls:0});
});
test('a reentrant scope callback cannot dispatch any work after poisoning owner',async()=>{
 let owner,dispatch=0,closed=0;const forbidden=()=>{dispatch++;throw Error('not permitted');};
 owner=createDocumentJourneyQualificationSupervisor({scope:{...scope,backendId:'memory:reentrant-scope'},startedAtMs:1000,notAfterMs:4000,now:()=>1000,
  assertScope:()=>{owner.run().catch(()=>{});return true;},ports:{isolation:forbidden,auxiliary:forbidden,prepareCanonical:forbidden,stage:forbidden,validateCanonical:forbidden,close:async()=>{closed++;return {closed:true,pending:0};}}});
 await assert.rejects(owner.run());assert.equal(dispatch,0);assert.equal(closed,1);
});
test('expiry across closure preserves closure evidence but cannot produce completion',async()=>{
 let s;s=setup(p=>({...p,close:async()=>{const evidence=await p.close();s.expire();return evidence;}}));await assert.rejects(s.owner.run());assert.equal(s.owner.diagnostic().closureVerified,true);assert.equal(s.owner.diagnostic().phase,'FAILED');assert.equal(s.owner.diagnostic().primary,'SCOPE');
});
test('rejected competing owner cannot close a backend while its first owner awaits',async()=>{
 let release,entered;const gate=new Promise(r=>release=r),ready=new Promise(r=>entered=r);
 const first=setup(p=>({...p,isolation:async()=>{entered();await gate;return p.isolation();}}),'memory:contended-backend');
 const running=first.owner.run();await ready;
 const second=setup(p=>({...p,close:async()=>{throw Error('foreign close');}}),'memory:contended-backend');await assert.rejects(second.owner.run());
 assert.equal(second.owner.diagnostic().closeAttempted,false);assert.equal(first.counts().closeCalls,0);
 first.revoke();release();await assert.rejects(running);assert.equal(first.counts().closeCalls,1);
});
