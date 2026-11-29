// Pure planned ownership and injected journey. No SDK/network/data access here.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {reconciliationRuntimeFixture} from './reconciliation-runtime-fixture.mjs';
import {cleanupOwnedManifest} from '../rules-affected-keys-fixture-ownership.mjs';
const hash=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
const copy=structuredClone;
export function requireDailyRevisionDemoScope(env){
  if(env.GCLOUD_PROJECT!=='demo-pal-package8-field-read-transactions'||env.GOOGLE_CLOUD_PROJECT!=='demo-pal-package8-field-read-transactions'
    ||env.FIRESTORE_EMULATOR_HOST!=='127.0.0.1:8095'||env.PAL_APPROVED_DAILY_REVISION_RUNTIME!=='CONTROL_ROOM_ONE_RUN'
    ||env.METADATA_SERVER_DETECTION!=='none')throw Error('P8_DAILY_REVISION_DEMO_GUARD_DENIED');
  for(const name of ['GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN','FIREBASE_AUTH_EMULATOR_HOST',
    'STORAGE_EMULATOR_HOST','PAL_ORDINARY_HISTORY_CURSOR_KEY','NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED'])
    if(env[name])throw Error('P8_DAILY_REVISION_DEMO_GUARD_DENIED');
}
export function dailyRevisionRuntimeFixture(owner,source){
  assert.match(owner,/^revision-[a-f0-9]{32}(?![\s\S])/);
  const base=reconciliationRuntimeFixture('reconcile-'+owner.slice(9),source),seed=new Map(copy([...base.seed]));
  const auths=new Map(copy([...base.auths])),author=base.author,attendee=base.peer,project=base.project;
  Object.assign(seed.get('users/'+author),{role:'foreman',accessLevel:'foreman'});
  seed.get('projects/'+project).foremanUids=[author];
  const admin=author.replace(/-author$/,'-admin'),adminUser={uid:admin,email:admin+'@example.invalid',emailVerified:true,disabled:false,
    tokensValidAfterTime:new Date(900000).toISOString(),multiFactor:{enrolledFactors:[{uid:'revision-admin-factor',factorId:'phone'}]}};
  auths.set(admin,adminUser);seed.set('users/'+admin,{uid:admin,email:adminUser.email,role:'admin',accessLevel:'admin',accountState:'active',disabled:false});
  seed.get('projects/'+project).memberUids.push(admin);
  const parentId='signed-original-'+owner.slice(9),parentPath='projects/'+project+'/fieldForms/'+parentId;
  const original={formKey:'daily-safety-meeting',documentData:{notes:'Original synthetic sheet',supervisor_signature:'Old synthetic supervisor',
    supervisor_date:'2026-10-31',signIns:[{printName:'Synthetic attendee',signature:'Old synthetic attendee'}]}};
  seed.set(parentPath,original);
  const parentFingerprint=source.prepareBase({id:parentId,projectId:project,...original}).parentFingerprint;
  const request={projectId:project,parentId,expectedParentFingerprint:parentFingerprint,changes:{notes:'Revised synthetic sheet'},
    correlationId:'revision-correlation-001',idempotencyKey:'revision-operation-001'};
  const revisionId='r_'+hash(['daily-safety-revision-v1','child',project,parentId,parentFingerprint]);
  const revisionOperation=hash(['daily-safety-revision-v1','operation',author,request.idempotencyKey]);
  const signatureBody=slotId=>({projectId:project,revisionId,slotId,signature:'Fresh synthetic '+slotId,confirmed:true,
    correlationId:'signature-correlation-'+slotId.replace(':','-'),idempotencyKey:'signature-operation-'+slotId.replace(':','-')});
  const signatureGroup=(actor,body)=>{
    const op=hash(['daily-safety-revision-signature-v1','operation',actor,body.idempotencyKey]);
    return ['dailySafetyRevisionSignatures/'+hash(['daily-safety-revision-signature-v1','slot',project,revisionId,body.slotId]),
      'dailySafetyRevisionSignoffOperations/'+op,'dailySafetyRevisionSignoffAudits/'+op];
  };
  const supervisor=signatureBody('supervisor'),own=signatureBody('attendee:0');
  const assignment={projectId:project,revisionId,slotId:'attendee:0',attendeeUid:attendee,expectedEmployeeId:attendee+'-employee',
    expectedLinkVersion:3,identityVerified:true,reason:'Synthetic explicit reviewed account assignment',
    correlationId:'assignment-correlation-001',idempotencyKey:'assignment-operation-001'};
  const assignmentId=hash(['daily-safety-revision-assignment-v1','slot',project,revisionId,assignment.slotId]);
  const assignmentOp=hash(['daily-safety-revision-assignment-v1','operation',admin,assignment.idempotencyKey]);
  const groups=[['projects/'+project+'/fieldForms/'+revisionId,'dailySafetyRevisionOperations/'+revisionOperation,'dailySafetyRevisionAudits/'+revisionOperation],
    signatureGroup(author,supervisor),['dailySafetyRevisionSignerBindings/'+assignmentId,
      'dailySafetyRevisionAssignmentClaims/'+hash(['daily-safety-revision-assignment-v1','uid',project,revisionId,attendee]),
      'dailySafetyRevisionAssignmentClaims/'+hash(['daily-safety-revision-assignment-v1','employee',project,revisionId,assignment.expectedEmployeeId]),
      'dailySafetyRevisionAssignmentOperations/'+assignmentOp,'dailySafetyRevisionAssignmentAudits/'+assignmentOp],signatureGroup(attendee,own)];
  const manifest=[...seed.keys(),...groups.flat()];assert.equal(seed.size,11);assert.equal(manifest.length,25);assert.equal(new Set(manifest).size,25);
  const auth=uid=>({uid,token:{email:auths.get(uid).email,email_verified:true,auth_time:990,iat:995,exp:1200,
    ...(uid===admin?{firebase:{sign_in_second_factor:'phone',second_factor_identifier:'revision-admin-factor'}}:{})}});
  return Object.freeze({owner,author,attendee,admin,project,parentPath,seed,auths,auth,request,revisionId,supervisor,own,assignment,
    groups:Object.freeze(groups.map(g=>Object.freeze(g))),manifest:Object.freeze(manifest)});
}

export async function exerciseDailyRevisionJourney({fixture:f,service,readRevision,writeCount}){
  const original=copy(f.seed.get(f.parentPath)),author=f.auth(f.author),admin=f.auth(f.admin),attendee=f.auth(f.attendee);
  const request={auth:author,data:copy(f.request)};
  const base=await service.getBase({auth:author,data:{projectId:f.project,parentId:f.request.parentId}});
  assert.equal(base.parentFingerprint,f.request.expectedParentFingerprint);
  const revision=await service.createRevision(request);assert.equal(revision.revisionId,f.revisionId);
  assert.deepEqual(await service.reconcile(request),revision);assert.equal(writeCount(),3);
  const stored=await readRevision(),fingerprint=stored.signoffRequirement.revisionFingerprint;
  assert.equal(stored.state,'awaiting-fresh-signoff');assert.equal(stored.documentData.signIns[0].signature,'');
  const sign=(auth,body)=>({auth,data:{...copy(body),expectedRevisionFingerprint:fingerprint}});
  const own=sign(attendee,f.own),supervisor=sign(author,f.supervisor);
  assert.deepEqual(await service.signRevision(own),{status:'held-unresolved-signer'});assert.equal(writeCount(),3);
  const signed=await service.signRevision(supervisor);assert.deepEqual(await service.reconcileRevisionSignature(supervisor),signed);assert.equal(writeCount(),6);
  const mapping={auth:admin,data:{...copy(f.assignment),expectedRevisionFingerprint:fingerprint}};
  const badAdmin={...admin,token:{...admin.token}};delete badAdmin.token.firebase;
  await assert.rejects(service.assignRevisionAttendee({...mapping,auth:badAdmin}),{code:'permission-denied'});assert.equal(writeCount(),6);
  const mapped=await service.assignRevisionAttendee(mapping);
  assert.deepEqual(await service.reconcileRevisionAttendeeAssignment(mapping),mapped);assert.equal(writeCount(),11);
  const signedOwn=await service.signRevision(own);assert.deepEqual(await service.reconcileRevisionSignature(own),signedOwn);assert.equal(writeCount(),14);
  await assert.rejects(service.signRevision(sign(attendee,f.supervisor)),{code:'permission-denied'});
  await assert.rejects(service.createRevision({...request,auth:attendee}),{code:'permission-denied'});assert.equal(writeCount(),14);
  assert.equal((await readRevision()).state,'awaiting-fresh-signoff');assert.deepEqual(f.seed.get(f.parentPath),original);
  return Object.freeze({revision,mapped,signed,signedOwn,writes:14,completionClaim:false});
}

export function validateDailyRevisionRows({fixture:f,planned,rows,readTimestamp,earliestSeconds,latestSeconds}){
  assert.equal(f.seed.size,11);assert.equal(f.manifest.length,25);assert.equal(rows.length,25);
  assert.deepEqual(f.groups.map(g=>g.length),[3,3,5,3]);assert.equal(new Set(f.manifest).size,25);
  assert.deepEqual(f.manifest,[...f.seed.keys(),...f.groups.flat()]);
  assert.ok(Number.isSafeInteger(earliestSeconds)&&Number.isSafeInteger(latestSeconds)&&earliestSeconds<=latestSeconds);
  assert.ok([...planned.keys()].every(p=>f.groups.flat().includes(p)));
  const stamps=new Map();
  for(let i=0;i<rows.length;i++){
    const row=rows[i],p=f.manifest[i];assert.equal(typeof row.exists,'boolean');if(!row.exists)continue;
    const data=row.data();if(f.seed.has(p)){assert.deepEqual(data,f.seed.get(p));continue;}
    assert.ok(planned.has(p));const {createdAt,...fields}=data;assert.deepEqual(fields,planned.get(p));
    const t=readTimestamp(createdAt);assert.deepEqual(Object.keys(t).sort(),['nanoseconds','seconds']);
    assert.ok(Number.isSafeInteger(t.seconds)&&t.seconds>=earliestSeconds&&t.seconds<=latestSeconds);
    assert.ok(Number.isInteger(t.nanoseconds)&&t.nanoseconds>=0&&t.nanoseconds<=999999999);stamps.set(p,t);
  }
  for(const group of f.groups){const present=group.filter(p=>stamps.has(p));assert.ok(present.length===0||present.length===group.length);
    for(const p of present)assert.deepEqual(stamps.get(p),stamps.get(group[0]));}
}

// Future separately approved synthetic cleanup only; these ports perform no I/O
// until called. ALL25 exact contents are validated before ANY removal.
export async function cleanupDailyRevisionFixture({fixture:f,planned,readAll,remove,readTimestamp,earliestSeconds,latestSeconds}){
  const rows=await readAll(f.manifest);
  validateDailyRevisionRows({fixture:f,planned,rows,readTimestamp,earliestSeconds,latestSeconds});
  let removing=false;
  await cleanupOwnedManifest({manifest:f.manifest,owner:f.owner,read:async p=>{
    const index=f.manifest.indexOf(p);assert.ok(index>=0);const current=await readAll([p]);assert.equal(current.length,1);
    if(removing){assert.equal(current[0].exists,false);return null;}
    assert.equal(current[0].exists,rows[index].exists);if(!current[0].exists)return null;
    assert.deepEqual(current[0].data(),rows[index].data());return {fixtureOwner:f.owner};
  },remove:async p=>{removing=true;return remove(p);}});
}
