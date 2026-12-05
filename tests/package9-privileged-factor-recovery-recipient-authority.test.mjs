import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import fs from 'node:fs';
const require=createRequire(import.meta.url),events=require('../functions/privileged-factor-recovery-security-event'),
  authority=require('../functions/privileged-factor-recovery-recipient-authority'),notifications=
  require('../functions/privileged-factor-recovery-notification-policy'),denied=e=>e?.code==='permission-denied',now=2_700_000_000;
const started=events.createPrivilegedFactorRecoverySecurityEvent({eventType:'RECOVERY_STARTED',operationId:'e'.repeat(64),
  subjectUid:'target',action:'lost-factor-recovery',createdAt:now});
function fixture(){const profiles={target:{uid:'target',role:'office',accessLevel:'office',accountState:'factor-recovery-pending',disabled:true},
  'admin-a':{uid:'admin-a',role:'admin',accessLevel:'admin',accountState:'active',disabled:false},
  'admin-b':{uid:'admin-b',role:'admin',accessLevel:'admin',accountState:'active',disabled:false}},users={};
  for(const uid of Object.keys(profiles))users[uid]={uid,disabled:false,emailVerified:true};const reads=[];return {profiles,users,reads,
    make:(securityRecipientUids=['admin-a','admin-b'])=>authority.createPrivilegedFactorRecoveryRecipientAuthority({securityRecipientUids,
      readProfileProjection:async uid=>(reads.push(`p:${uid}`),profiles[uid]),readAuthUserProjection:async uid=>(reads.push(`a:${uid}`),users[uid])})};}
test('exact named evidence resolves only current Admin security recipients and an eligible subject',async()=>{const f=fixture(),result=await f.make().resolve(started);
  assert.deepEqual(result,{subjectRecipientUid:'target',securityRecipientUids:['admin-a','admin-b']});
  assert.equal(result.subjectRecipientUid,started.subjectUid);assert.deepEqual(notifications.createPrivilegedFactorRecoveryNotificationPolicy(
    {securityRecipientUids:result.securityRecipientUids}).createPlan(started).map(row=>row.recipientUid),
    ['admin-a','admin-b','target']);
  assert.deepEqual(f.reads.sort(),['a:admin-a','a:admin-b','a:target','p:admin-a','p:admin-b','p:target']);});
test('security authority drift denies and recovering configured subject is excluded without suppressing others',async()=>{for(const mutate of [
  f=>f.profiles['admin-a'].role='office',f=>f.profiles['admin-a'].accessLevel='office',f=>f.profiles['admin-a'].accountState='factor-recovery-pending',
  f=>f.profiles['admin-a'].disabled=true,f=>f.users['admin-a'].disabled=true,f=>f.users['admin-a'].emailVerified=false]){const f=fixture();mutate(f);
    await assert.rejects(f.make().resolve(started),denied);}const f=fixture();f.profiles.target={...f.profiles.target,role:'admin',accessLevel:'admin'};
  const resolved=await f.make(['admin-a','target']).resolve(started);assert.deepEqual(resolved.securityRecipientUids,['admin-a']);
  const rows=notifications.createPrivilegedFactorRecoveryNotificationPolicy({securityRecipientUids:resolved.securityRecipientUids}).createPlan(started);
  assert.deepEqual(rows.map(row=>[row.recipientUid,row.audience]),[['admin-a','security'],['target','subject']]);
  await assert.rejects(f.make(['target']).resolve(started),denied);});
test('subject eligibility is event-specific and malformed named evidence fails closed',async()=>{const rotation=events.createPrivilegedFactorRecoverySecurityEvent(
  {eventType:'ROTATION_COMPLETED',subjectUid:'target',generation:1,createdAt:now});let f=fixture();await assert.rejects(f.make().resolve(rotation),denied);
  f=fixture();f.profiles.target={...f.profiles.target,accountState:'active',disabled:false};assert.equal((await f.make().resolve(rotation)).subjectRecipientUid,'target');
  for(const mutate of [f=>f.profiles.target.extra=true,f=>f.users.target.uid='other',f=>delete f.users.target.emailVerified]){f=fixture();mutate(f);
    await assert.rejects(f.make().resolve(started),denied);}});
test('authority is unwired and has no contacts query list delivery or persistence surface',()=>{const source=fs.readFileSync(new URL(
  '../functions/privileged-factor-recovery-recipient-authority.js',import.meta.url),'utf8'),index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.doesNotMatch(index,/privileged-factor-recovery-recipient-authority/);assert.doesNotMatch(source,/email(?!Verified)|phone|address|channel|message|body|proofId|capability|recoveryCode|factorUid|token/);
  assert.doesNotMatch(source,/\.collection\(|\.doc\(|\.where\(|\.list|\.set\(|\.create\(|\.update\(|\.delete\(|onCall|onRequest|fetch\(|https?:|console\.|logger\./i);});
