import test from 'node:test';import assert from 'node:assert/strict';import {createRequire} from 'node:module';import crypto from 'node:crypto';import fs from 'node:fs';
const require=createRequire(import.meta.url),events=require('../functions/privileged-factor-recovery-security-event'),authorities=
  require('../functions/privileged-factor-recovery-recipient-authority'),routes=require('../functions/privileged-factor-recovery-route-policy'),
  envelopes=require('../functions/privileged-factor-recovery-delivery-envelope'),denied=e=>e?.code==='permission-denied',now=2_900_000_000;
const started=events.createPrivilegedFactorRecoverySecurityEvent({eventType:'RECOVERY_STARTED',operationId:'9'.repeat(64),subjectUid:'target',
  action:'lost-factor-recovery',createdAt:now});
function real(event=started){const profiles={target:{uid:'target',role:'admin',accessLevel:'admin',accountState:event.eventType==='ROTATION_COMPLETED'?'active':'factor-recovery-pending',disabled:event.eventType!=='ROTATION_COMPLETED'},
  'admin-a':{uid:'admin-a',role:'admin',accessLevel:'admin',accountState:'active',disabled:false},
  'admin-b':{uid:'admin-b',role:'admin',accessLevel:'admin',accountState:'active',disabled:false}},users={target:{uid:'target',disabled:false,emailVerified:true},
  'admin-a':{uid:'admin-a',disabled:false,emailVerified:true},'admin-b':{uid:'admin-b',disabled:false,emailVerified:true}},authority=
  authorities.createPrivilegedFactorRecoveryRecipientAuthority({securityRecipientUids:['admin-a','admin-b'],
    readProfileProjection:async id=>profiles[id],readAuthUserProjection:async id=>users[id]}),routePolicy=routes.createPrivilegedFactorRecoveryRoutePolicy({recipientAuthority:authority,
    readRouteProjection:async(recipientUid,routeKind)=>({recipientUid,routeKind,routeRef:(recipientUid==='target'?'1':recipientUid==='admin-a'?'2':'3').repeat(64),status:'active',verified:true,version:1})});
  return {routePolicy,composer:envelopes.createPrivilegedFactorRecoveryDeliveryEnvelopeComposer({routePolicy})};}
function id(row){return crypto.createHash('sha256').update(JSON.stringify([row.schemaVersion,row.eventSchemaVersion,row.eventId,row.eventType,
  row.notificationSchemaVersion,row.notificationId,row.routeSetSchemaVersion,row.routeSetId,row.routeCount,row.routeSchemaVersion,row.routeBindingId,row.recipientUid,row.audience,row.routeKind,
  row.routeRef,row.contentSchemaVersion,row.templateId,row.title,row.body,row.status,row.createdAt]),'utf8').digest('hex');}
function setId(value){return crypto.createHash('sha256').update(JSON.stringify([value.schemaVersion,value.eventId,value.subjectRecipientUid,
  value.securityRecipientUids,value.routeCount,value.bindings.map(row=>[row.schemaVersion,row.routeBindingId,row.notificationId,row.eventId,
    row.recipientUid,row.audience,row.routeKind,row.routeRef])]),'utf8').digest('hex');}
function changedSet(value,bindings,extra={}){const changed={...value,...extra,bindings,routeCount:bindings.length};changed.routeSetId=setId(changed);return changed;}
test('real G to F to H to I composition yields deterministic frozen pending envelopes',async()=>{const first=await real().composer.compose(started),second=await real().composer.compose(started);
  assert.deepEqual(first,second);assert.ok(Object.isFrozen(first)&&first.every(Object.isFrozen));assert.deepEqual(first.map(row=>[row.recipientUid,row.audience,row.routeKind]),
    [['admin-a','security','PAL_SECURITY_OPERATIONS'],['admin-b','security','PAL_SECURITY_OPERATIONS'],['target','subject','PAL_ACCOUNT_SECURITY']]);
  assert.equal(new Set(first.map(row=>row.routeSetId)).size,1);assert.ok(first.every(row=>row.routeCount===3));for(const row of first){assert.equal(row.envelopeId,id(row));
    assert.equal(row.eventId,started.eventId);assert.equal(row.eventType,started.eventType);assert.equal(row.templateId,'RECOVERY_STARTED');assert.equal(row.status,'pending');
    assert.equal(row.createdAt,started.createdAt);assert.doesNotMatch(`${row.title} ${row.body}`,/target|admin-a|9{16}|https?:|@/i);}});
test('all exact event types map internally to only their approved fixed template and content',async()=>{const cases=[
  events.createPrivilegedFactorRecoverySecurityEvent({eventType:'ROTATION_COMPLETED',subjectUid:'target',generation:4,createdAt:now}),started,
  events.createPrivilegedFactorRecoverySecurityEvent({eventType:'RECOVERY_RESET_CONFIRMED',operationId:'8'.repeat(64),subjectUid:'target',action:'lost-factor-recovery',createdAt:now+1})];
  const expected=['RECOVERY_CODE_ROTATED','RECOVERY_STARTED','RECOVERY_RESET_CONFIRMED'];for(let index=0;index<cases.length;index++){
    const rows=await real(cases[index]).composer.compose(cases[index]);assert.ok(rows.every(row=>row.templateId===expected[index]&&row.contentSchemaVersion==='P9_RECOVERY_NOTIFICATION_CONTENT_V1'));}});
test('caller rows config routes content and extra arguments cannot enter the event-only API',async()=>{let calls=0;const composer=
  envelopes.createPrivilegedFactorRecoveryDeliveryEnvelopeComposer({routePolicy:{resolve:async()=>{calls++;return [];}}});for(const value of [
    {...started,status:'sent'},{...started,rows:[]},{...started,routeRef:'1'.repeat(64)},{...started,title:'custom'},Object.assign({},started,{eventId:'7'.repeat(64)})])
    await assert.rejects(composer.compose(value),denied);await assert.rejects(composer.compose(started,[]),denied);assert.equal(calls,0);
  assert.throws(()=>envelopes.createPrivilegedFactorRecoveryDeliveryEnvelopeComposer({routePolicy:{resolve:async()=>[],extra:true}}),denied);
  assert.throws(()=>envelopes.createPrivilegedFactorRecoveryDeliveryEnvelopeComposer({routePolicy:{resolve:async()=>[]},rows:[]}),denied);});
test('malformed duplicate unsorted cross-event and partial route output fails closed',async()=>{const valid=await real().routePolicy.resolve(started),other=
    events.createPrivilegedFactorRecoverySecurityEvent({eventType:'RECOVERY_STARTED',operationId:'7'.repeat(64),subjectUid:'target',action:'lost-factor-recovery',createdAt:now}),
    otherRows=await real(other).routePolicy.resolve(other),attempts=[changedSet(valid,valid.bindings.filter(row=>row.recipientUid!=='admin-a')),
      changedSet(valid,valid.bindings.filter(row=>row.recipientUid!=='admin-b')),changedSet(valid,valid.bindings.slice(0,2)),
      changedSet(valid,[...valid.bindings].reverse()),changedSet(valid,[valid.bindings[0],valid.bindings[0],valid.bindings[2]]),otherRows,
      changedSet(valid,valid.bindings.map((row,index)=>index?row:{...row,notificationId:'6'.repeat(64)})),
      changedSet(valid,valid.bindings.map((row,index)=>index?row:{...row,routeKind:'PAL_ACCOUNT_SECURITY'})),
      changedSet(valid,valid.bindings.map((row,index)=>index?row:{...row,extra:true})),
      changedSet(valid,valid.bindings.map((row,index)=>index===2?{...row,audience:'subject-security'}:row)),{...valid,extra:true}];
  for(const rows of attempts){const composer=envelopes.createPrivilegedFactorRecoveryDeliveryEnvelopeComposer({routePolicy:{resolve:async()=>rows}});
    await assert.rejects(composer.compose(started),denied);}});
test('authority or route failure yields no partial result and composer remains local and unwired',async()=>{for(const failure of [()=>{throw new Error('route');},
  ()=>Promise.reject(new Error('route'))]){const composer=envelopes.createPrivilegedFactorRecoveryDeliveryEnvelopeComposer({routePolicy:{resolve:failure}});
  await assert.rejects(composer.compose(started),denied);}const source=fs.readFileSync(new URL('../functions/privileged-factor-recovery-delivery-envelope.js',import.meta.url),'utf8'),
  index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');assert.doesNotMatch(index,/privileged-factor-recovery-delivery-envelope/);
  assert.doesNotMatch(source,/email|phone|address|credential|proofId|capability|recoveryCode|pepper|factorUid|token|metadata/i);
  assert.doesNotMatch(source,/\.collection\(|\.doc\(|\.where\(|\.list|(?:tx|db|ref)\.(?:set|create|update|delete)\(|onCall|onRequest|fetch\(|https?:|console\.|logger\.|retry/i);});
