import test from 'node:test';import assert from 'node:assert/strict';import {createRequire} from 'node:module';import fs from 'node:fs';
const require=createRequire(import.meta.url),events=require('../functions/privileged-factor-recovery-security-event'),plans=
  require('../functions/privileged-factor-recovery-notification-policy'),authorities=require('../functions/privileged-factor-recovery-recipient-authority'),
  routes=require('../functions/privileged-factor-recovery-route-policy'),
  denied=e=>e?.code==='permission-denied',event=events.createPrivilegedFactorRecoverySecurityEvent({eventType:'RECOVERY_STARTED',
    operationId:'f'.repeat(64),subjectUid:'target',action:'lost-factor-recovery',createdAt:2_800_000_000}),planner=
  plans.createPrivilegedFactorRecoveryNotificationPolicy({securityRecipientUids:['admin-a']});
function fixture(recipientAuthority={resolve:async value=>({subjectRecipientUid:value.subjectUid,securityRecipientUids:['admin-a']})}){const reads=[],policy=routes.createPrivilegedFactorRecoveryRoutePolicy({recipientAuthority,
  readRouteProjection:async(recipientUid,routeKind)=>(reads.push([recipientUid,routeKind]),{recipientUid,routeKind,
    routeRef:recipientUid==='target'?'1'.repeat(64):'2'.repeat(64),status:'active',verified:true,version:1})});return {reads,policy};}
test('exact named opaque routes bind subject and security audiences without contact values',async()=>{const f=fixture(),result=await f.policy.resolve(event);
  assert.equal(result.schemaVersion,'P9_RECOVERY_ROUTE_SET_V1');assert.equal(result.eventId,event.eventId);assert.equal(result.routeCount,2);
  assert.deepEqual(result.securityRecipientUids,['admin-a']);assert.deepEqual(result.bindings.map(row=>[row.recipientUid,row.routeKind]),
    [['admin-a','PAL_SECURITY_OPERATIONS'],['target','PAL_ACCOUNT_SECURITY']]);assert.ok(Object.isFrozen(result)&&Object.isFrozen(result.securityRecipientUids)
    &&Object.isFrozen(result.bindings)&&result.bindings.every(row=>Object.isFrozen(row)&&/^[a-f0-9]{64}$/.test(row.routeRef)&&/^[a-f0-9]{64}$/.test(row.routeBindingId)));
  assert.match(result.routeSetId,/^[a-f0-9]{64}$/);
  assert.deepEqual(f.reads,[['admin-a','PAL_SECURITY_OPERATIONS'],['target','PAL_ACCOUNT_SECURITY']]);});
test('combined audience uses one security-operations route',async()=>{const rotation=events.createPrivilegedFactorRecoverySecurityEvent({eventType:'ROTATION_COMPLETED',
  subjectUid:'admin-a',generation:1,createdAt:2_800_000_001}),f=fixture(),result=await f.policy.resolve(rotation);
  assert.equal(result.routeCount,1);assert.equal(result.bindings[0].audience,'subject-security');assert.equal(result.bindings[0].routeKind,'PAL_SECURITY_OPERATIONS');});
test('route identity status verification version and authority drift fail before route reads',async()=>{for(const mutate of [r=>r.recipientUid='other',r=>r.routeKind='CUSTOM',
  r=>r.routeRef='bad',r=>r.status='disabled',r=>r.verified=false,r=>r.version=2,r=>r.extra=true]){const policy=routes.createPrivilegedFactorRecoveryRoutePolicy({recipientAuthority:{resolve:async value=>({subjectRecipientUid:value.subjectUid,securityRecipientUids:['admin-a']})},
    readRouteProjection:async(recipientUid,routeKind)=>{const row={recipientUid,routeKind,routeRef:'3'.repeat(64),status:'active',verified:true,version:1};mutate(row);return row;}});
  await assert.rejects(policy.resolve(event),denied);}for(const value of [{subjectRecipientUid:'other',securityRecipientUids:['admin-a']},
    {subjectRecipientUid:'target',securityRecipientUids:[]},{subjectRecipientUid:'target',securityRecipientUids:['admin-b','admin-a']},
    {subjectRecipientUid:'target',securityRecipientUids:['admin-a'],extra:true}]){const f=fixture({resolve:async()=>value});
    await assert.rejects(f.policy.resolve(event),denied);assert.equal(f.reads.length,0);}});
test('real recipient authority composes recovery subject-only and other-Admin security routes',async()=>{const profiles={target:{uid:'target',role:'admin',accessLevel:'admin',accountState:'factor-recovery-pending',disabled:true},
  'admin-a':{uid:'admin-a',role:'admin',accessLevel:'admin',accountState:'active',disabled:false}},users={target:{uid:'target',disabled:false,emailVerified:true},'admin-a':{uid:'admin-a',disabled:false,emailVerified:true}},authority=
  authorities.createPrivilegedFactorRecoveryRecipientAuthority({securityRecipientUids:['admin-a','target'],readProfileProjection:async id=>profiles[id],readAuthUserProjection:async id=>users[id]}),f=fixture(authority),rows=await f.policy.resolve(event);
  assert.deepEqual(rows.bindings.map(row=>[row.recipientUid,row.audience]),[['admin-a','security'],['target','subject']]);
  assert.deepEqual(rows.securityRecipientUids,['admin-a']);});
test('route policy is unwired with no contacts content persistence transport or export',()=>{const source=fs.readFileSync(new URL('../functions/privileged-factor-recovery-route-policy.js',import.meta.url),'utf8'),index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.doesNotMatch(index,/privileged-factor-recovery-route-policy/);assert.doesNotMatch(source,/email|phone|address|channel|message|body|proofId|capability|recoveryCode|factorUid|token/);
  assert.doesNotMatch(source,/\.collection\(|\.doc\(|\.where\(|\.list|(?:tx|db|ref)\.(?:set|create|update|delete)\(|onCall|onRequest|fetch\(|https?:|console\.|logger\./i);});
