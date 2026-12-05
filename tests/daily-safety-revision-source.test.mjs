import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import path from 'node:path';
import {createRequire} from 'node:module';
import {buildDailySafetyRevisionSource,REVISION_PINS} from '../tools/package8-daily-safety-revision-source.mjs';
import {buildServerPendingSource} from '../tools/package8-server-pending-source.mjs';
import {sha} from '../tools/package8-legacy-incident-candidate.mjs';
import {fixture} from './helpers/linked-field-submission-fixture.mjs';
const read=name=>fs.readFileSync(new URL('../'+name,import.meta.url));
test('revision addon preserves all 54 old files routes and default gate; new closure exact and unqualified',()=>{
  const base=buildServerPendingSource(),built=buildDailySafetyRevisionSource();
  assert.equal(Object.keys(built.files).length,65);assert.deepEqual(built.manifest.callableNames,base.manifest.callableNames);
  assert.equal(built.manifest.canonicalFiles,base.manifest.canonicalFiles+10);
  for(const [name,source]of Object.entries(base.files))assert.equal(built.files[name],source);
  for(const row of built.manifest.files){assert.equal(sha(built.files[row.path]),row.sha256);assert.equal(Buffer.byteLength(built.files[row.path]),row.bytes);}
  for(const [name,source]of Object.entries(built.files).filter(([p])=>/daily-safety-revision.*\.js$/.test(p)))new vm.Script(source,{filename:name});
  assert.match(built.manifest.qualification,/UNQUALIFIED/);assert.equal(built.manifest.main,base.manifest.main);
});
test('revision source refuses each pin drift without SDK dependency resolution or source adoption',()=>{
  for(const name of Object.keys(REVISION_PINS))assert.throws(()=>buildDailySafetyRevisionSource(n=>n===name?Buffer.concat([read(n),Buffer.from(' ') ]):read(n)),{message:'DAILY_REVISION_SOURCE_DENIED'});
});
function loadFactory(){
  const built=buildDailySafetyRevisionSource(),cache=new Map(),native=createRequire(import.meta.url);
  const load=name=>{
    if(cache.has(name))return cache.get(name).exports;
    assert.ok(Object.hasOwn(built.files,name));const module={exports:{}};cache.set(name,module);
    if(name.endsWith('.json')){module.exports=JSON.parse(built.files[name]);return module.exports;}
    new Function('module','exports','require',built.files[name])(module,module.exports,spec=>{
      if(spec==='node:crypto')return native(spec);assert.ok(spec.startsWith('.'));
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(!path.posix.extname(target))target+='.js';return load(target);
    });return module.exports;
  };
  return load(built.manifest.revisionFactory);
}
test('actual generated fixed classifier factory loads local models only and forbids classifier overrides',async()=>{
  const factory=loadFactory();let calls=0;
  class Timestamp{get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
  class FieldValue{static serverTimestamp(){return new FieldValue();}}
  const options={db:{doc:()=>{calls++;},collection:()=>{calls++;},runTransaction:()=>{calls++;}},authApi:{getUser:()=>{calls++;}},
    now:()=>1000,readActivationMode:()=> 'disabled',Timestamp,FieldValue};
  const denied={code:'permission-denied',message:'Daily safety revision is unavailable.'};
  assert.throws(()=>factory({...options,canUseLegacyFieldForm:()=>true}),denied);
  const service=factory(options);assert.equal(calls,0);await assert.rejects(service.getBase({}),denied);assert.equal(calls,0);
});
test('closed fixed factory composes authoring supervisor signing and explicit confirmation with model timestamps only',async()=>{
  const f=fixture(),factory=loadFactory();f.auth.tokensValidAfterTime=new Date(900000).toISOString();
  Object.assign(f.docs.get('users/auth-1'),{role:'foreman',accessLevel:'foreman'});f.docs.get('projects/project-1').foremanUids=['auth-1'];
  class Timestamp{constructor(s,n){this._seconds=s;this._nanoseconds=n;}get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
  class FieldValue{static serverTimestamp(){return new FieldValue();}}
  // SDK-shaped Timestamp model only. Existing fixture persists plain values;
  // adapt snapshot copies, never original stored bytes, for strict provider QA.
  const db={...f.options.db,runTransaction:(callback,opts)=>f.options.db.runTransaction(tx=>callback({...tx,get:async ref=>{
    const snap=await tx.get(ref);if(!snap.exists||typeof snap.data!=='function')return snap;
    return {...snap,data:()=>{const row=snap.data();if(row.createdAt)row.createdAt=new Timestamp(row.createdAt.seconds,row.createdAt.nanoseconds);return row;}};
  }}),opts)};
  const service=factory({db,authApi:f.options.authApi,now:()=>1000,readActivationMode:()=> 'enabled',Timestamp,FieldValue});
  const auth={uid:'auth-1',token:{email:f.auth.email,email_verified:true,auth_time:990,iat:995,exp:1200}};
  f.docs.set('projects/project-1/fieldForms/sheet-1',{formKey:'daily-safety-meeting',documentData:{notes:'Original',
    supervisor_signature:'Old supervisor',supervisor_date:'2026-10-31',signIns:[{printName:'Synthetic',signature:'Old attendee'}]}});
  const base=await service.getBase({auth,data:{projectId:'project-1',parentId:'sheet-1'}});
  const result=await service.createRevision({auth,data:{projectId:'project-1',parentId:'sheet-1',expectedParentFingerprint:base.parentFingerprint,
    changes:{notes:'Revised'},correlationId:'correlation-123',idempotencyKey:'idempotency-123'}});
  const selector={projectId:'project-1',revisionId:result.revisionId,slotId:'supervisor'};
  const supervisor=await db.runTransaction(tx=>service.authorizeStoredSignerInTransaction(tx,auth,selector),{maxAttempts:3});
  assert.equal(supervisor.allowed,true);assert.equal(supervisor.authorizesCompletion,false);
  const attendee=await db.runTransaction(tx=>service.authorizeStoredSignerInTransaction(tx,auth,{...selector,slotId:'attendee:0'}),{maxAttempts:3});
  assert.equal(attendee.status,'held-unresolved-signer');assert.equal(attendee.authorizesCompletion,false);assert.equal(f.counts().commits,1);
  assert.equal(Object.hasOwn(service,'authorizeSignerInTransaction'),false);
  const request={auth,data:{...selector,expectedRevisionFingerprint:supervisor.revisionFingerprint,signature:'Fresh synthetic signature',confirmed:true,
    correlationId:'signature-correlation-123',idempotencyKey:'signature-idempotency-123'}};
  const signed=await service.signRevision(request);assert.equal(signed.status,'signature-recorded-awaiting-completion');
  assert.deepEqual(await service.reconcileRevisionSignature(request),signed);assert.equal(f.counts().commits,2);
  const held=await service.signRevision({...request,data:{...request.data,slotId:'attendee:0'}});
  assert.deepEqual(held,{status:'held-unresolved-signer'});assert.equal(f.counts().commits,2);
  assert.equal(f.docs.get('projects/project-1/fieldForms/'+result.revisionId).state,'awaiting-fresh-signoff');
  const adminUser={uid:'admin-9',email:'admin@example.invalid',emailVerified:true,disabled:false,tokensValidAfterTime:new Date(900000).toISOString(),
    multiFactor:{enrolledFactors:[{uid:'admin-factor',factorId:'phone'}]}};
  f.docs.set('users/admin-9',{uid:adminUser.uid,email:adminUser.email,role:'admin',accessLevel:'admin',accountState:'active',disabled:false});
  f.docs.get('projects/project-1').memberUids.push('admin-9');
  const withAdmin=factory({db,authApi:{getUser:async uid=>uid==='admin-9'?structuredClone(adminUser):f.options.authApi.getUser(uid)},
    now:()=>1000,readActivationMode:()=> 'enabled',Timestamp,FieldValue});
  const adminAuth={uid:'admin-9',token:{email:adminUser.email,email_verified:true,auth_time:990,iat:995,exp:1200,
    firebase:{sign_in_second_factor:'phone',second_factor_identifier:'admin-factor'}}};
  const mapping={auth:adminAuth,data:{projectId:'project-1',revisionId:result.revisionId,slotId:'attendee:0',expectedRevisionFingerprint:supervisor.revisionFingerprint,
    attendeeUid:'auth-1',expectedEmployeeId:'employee-1',expectedLinkVersion:2,identityVerified:true,reason:'Explicit reviewed account assignment',
    correlationId:'mapping-correlation-123',idempotencyKey:'mapping-idempotency-123'}};
  const mapped=await withAdmin.assignRevisionAttendee(mapping);assert.deepEqual(await withAdmin.reconcileRevisionAttendeeAssignment(mapping),mapped);
  const own={...request,data:{...request.data,slotId:'attendee:0',idempotencyKey:'attendee-signature-key-123'}};
  const signedAttendee=await withAdmin.signRevision(own);assert.deepEqual(await withAdmin.reconcileRevisionSignature(own),signedAttendee);
  assert.equal(f.counts().commits,4);assert.equal(f.docs.get('dailySafetyRevisionSignatures/'+signedAttendee.signatureId).assignmentId,mapped.assignmentId);
});
