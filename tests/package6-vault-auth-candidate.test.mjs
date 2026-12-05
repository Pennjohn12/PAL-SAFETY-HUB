import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import vm from 'node:vm';
import {buildVaultAuthCandidate} from '../tools/package6-vault-auth-candidate.mjs';
import {payrollReviewFixture} from './helpers/sensitive-payroll-review-fixture.mjs';
const require=createRequire(import.meta.url),{createSensitiveVaultActorCandidate}=require('../functions-public-intake/sensitive-vault-actor-candidate');
function fixture(){const f=payrollReviewFixture();let mode='enabled',reads=0;
  const policy=createSensitiveVaultActorCandidate({authApi:f.options.authApi,now:f.options.now,readActivationMode:()=>mode,readProfile:async uid=>{assert.equal(uid,f.uid);reads++;return structuredClone(f.profile);}});
  return {f,policy,reads:()=>reads,mode:m=>mode=m};}
test('inactive vault guard reuses fresh MFA current UID and exact entitlement policy; disabled mode reads nothing',async()=>{
  const p=fixture();assert.equal((await p.policy.requireActor(p.f.auth)).uid,p.f.uid);assert.equal(p.reads(),2);
  const disabled=fixture();disabled.mode('disabled');await assert.rejects(disabled.policy.requireActor(disabled.f.auth),/Protected vault access is unavailable/);assert.equal(disabled.reads(),0);
});
test('stale absent or expired MFA disabled account revoked entitlement and provider failures deny with fixed errors',async()=>{
  for(const change of [p=>p.f.auth.token.auth_time=0,p=>delete p.f.auth.token.firebase.sign_in_second_factor,p=>p.f.auth.token.exp=999,p=>p.f.user.disabled=true,p=>p.f.profile.sensitiveVaultAccess=false,p=>p.f.profile.operationLock={},p=>p.f.onAuth(()=>{throw Error('PRIVATE provider token');})]){
    const p=fixture();change(p);await assert.rejects(p.policy.requireActor(p.f.auth),e=>e.code==='permission-denied'&&e.message==='Protected vault access is unavailable.');
  }
});
test('post-provider entitlement drift cannot return the previously authorized vault actor',async()=>{
  const p=fixture();p.f.onAuth(()=>{p.f.profile.sensitiveVaultAccess=false;});await assert.rejects(p.policy.requireActor(p.f.auth),/Protected vault access is unavailable/);
});
test('candidate Admin-only identity approval denies an entitled Office actor before transaction and retains independent valid Admin control',async()=>{
  const candidate=buildVaultAuthCandidate();let handler,writes=0;const row={state:'pending',requesterUid:'synthetic-requester',expiresAt:{toMillis:()=>Date.now()+60000}};
  const begin=candidate.source.indexOf('exports.approveSensitiveIntakeDownloadV1 ='),end=candidate.source.indexOf('exports.listSensitiveVaultApprovalsV1 =',begin);
  let actor={uid:'synthetic-admin',role:'admin'};class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const scope={exports:{},VAULT_RUNTIME:{},onCall:(_,fn)=>(handler=fn),requireFreshSensitiveVaultActor:async()=>actor,HttpsError,text:v=>v,FieldValue:{serverTimestamp:()=>({synthetic:true})},
    db:{collection:()=>({doc:()=>({})}),runTransaction:async fn=>fn({get:async()=>({exists:true,data:()=>row}),update:()=>{writes++;}})}};
  vm.runInNewContext(candidate.source.slice(begin,end),scope);actor={uid:'synthetic-office',role:'office'};
  await assert.rejects(handler({auth:{uid:actor.uid},data:{approvalId:'synthetic-approval'}}),{code:'permission-denied'});assert.equal(writes,0);
  actor={uid:'synthetic-admin',role:'admin'};assert.equal((await handler({auth:{uid:actor.uid},data:{approvalId:'synthetic-approval'}})).status,'approved');assert.equal(writes,1);
  actor={uid:row.requesterUid,role:'admin'};await assert.rejects(handler({auth:{uid:actor.uid},data:{approvalId:'synthetic-approval'}}));assert.equal(writes,1);
});
test('pinned candidate is inactive and retains freshness before signing/private response; drift refuses preparation',()=>{
  const c=buildVaultAuthCandidate();assert.equal(c.routes.length,6);assert.match(c.source,/PAL_P6_VAULT_ACTIVATION_MODE/);assert.equal(c.state,'INACTIVE_SOURCE_ONLY_NOT_RUNTIME_OR_DEPLOYMENT_QUALIFIED');
  assert.match(c.source,/await requireFreshSensitiveVaultActor\(request.auth\);\n  let url;\n  try \{\n    \[url\] = await file.getSignedUrl/);
  assert.match(c.source,/await requireFreshSensitiveVaultActor\(request.auth\);\n  return \{ vault: snap.data\(\) \}/);
  assert.throws(()=>buildVaultAuthCandidate(()=>Buffer.from('changed')),/P6_VAULT_AUTH_SOURCE_DRIFT/);
  new vm.Script('(function(require,module,exports){'+c.source+'\n})'); // parse only, no SDK evaluation
});
