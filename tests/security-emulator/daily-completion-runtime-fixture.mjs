// Pure source/ownership preparation; never SDK/network/data access by itself.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {dailyRevisionRuntimeFixture,exerciseDailyRevisionJourney,validateDailyRevisionRows,requireDailyRevisionDemoScope} from './daily-revision-runtime-fixture.mjs';
import {cleanupOwnedManifest} from '../rules-affected-keys-fixture-ownership.mjs';
const hash=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
export function requireDailyCompletionDemoScope(env){
  requireDailyRevisionDemoScope({...env,PAL_APPROVED_DAILY_REVISION_RUNTIME:env.PAL_APPROVED_DAILY_COMPLETION_RUNTIME});
}
export function dailyCompletionRuntimeFixture(owner,source){
  const base=dailyRevisionRuntimeFixture(owner,source),version='daily-safety-revision-signature-v2';
  const signatureGroup=(uid,body)=>{const op=hash([version,'operation',uid,body.idempotencyKey]);return [
    'dailySafetyRevisionSignatures/'+hash([version,'slot',base.project,base.revisionId,body.slotId]),
    'dailySafetyRevisionSignoffOperations/'+op,'dailySafetyRevisionSignoffAudits/'+op];};
  const completion={projectId:base.project,revisionId:base.revisionId,correlationId:'completion-correlation-001',idempotencyKey:'completion-operation-001'};
  const completionId=hash(['daily-safety-revision-completion-v1','revision',base.project,base.revisionId]);
  const op=hash(['daily-safety-revision-completion-v1','operation',base.author,completion.idempotencyKey]);
  const groups=[base.groups[0],signatureGroup(base.author,base.supervisor),base.groups[2],signatureGroup(base.attendee,base.own),[
    'dailySafetyRevisionCompletions/'+completionId,'dailySafetyRevisionCompletionOperations/'+op,'dailySafetyRevisionCompletionAudits/'+op]];
  const manifest=[...base.seed.keys(),...groups.flat()];assert.equal(manifest.length,28);assert.equal(new Set(manifest).size,28);
  return Object.freeze({...base,completion:Object.freeze(completion),completionId,groups:Object.freeze(groups.map(g=>Object.freeze(g))),manifest:Object.freeze(manifest)});
}
export async function exerciseDailyCompletionJourney(options){
  const {fixture:f,service,readRevision,writeCount}=options;
  const journey=await exerciseDailyRevisionJourney(options),row=await readRevision();
  const request={auth:f.auth(f.author),data:{projectId:f.completion.projectId,revisionId:f.completion.revisionId,
    expectedRevisionFingerprint:row.signoffRequirement.revisionFingerprint,correlationId:f.completion.correlationId,idempotencyKey:f.completion.idempotencyKey}};
  const result=await service.finalizeRevision(request);assert.equal(result.status,'revision-completed');assert.equal(result.completionId,f.completionId);
  assert.deepEqual(await service.reconcileRevisionCompletion(request),result);assert.equal(writeCount(),17);
  assert.deepEqual(await readRevision(),row); // Immutable terminal overlay, no sheet mutation.
  return Object.freeze({journey,completion:result,completionRequest:request,writes:17});
}
export function validateDailyCompletionRows(options){
  const {fixture:f,planned,rows,readTimestamp,earliestSeconds,latestSeconds}=options;
  assert.equal(f.manifest.length,28);assert.equal(rows.length,28);assert.equal(new Set(f.manifest).size,28);
  assert.deepEqual(f.groups.map(g=>g.length),[3,3,5,3,3]);assert.deepEqual(f.manifest,[...f.seed.keys(),...f.groups.flat()]);
  const subset={...f,groups:f.groups.slice(0,4),manifest:f.manifest.slice(0,25)},firstPaths=new Set(subset.groups.flat());
  validateDailyRevisionRows({...options,fixture:subset,planned:new Map([...planned].filter(([p])=>firstPaths.has(p))),rows:rows.slice(0,25)});
  assert.ok([...planned.keys()].every(p=>f.groups.flat().includes(p)));
  const present=[];
  for(let i=25;i<28;i++){
    const snap=rows[i];assert.equal(typeof snap.exists,'boolean');if(!snap.exists)continue;
    const p=f.manifest[i],{createdAt,...data}=snap.data();assert.ok(planned.has(p));assert.deepEqual(data,planned.get(p));
    const t=readTimestamp(createdAt);assert.deepEqual(Object.keys(t).sort(),['nanoseconds','seconds']);
    assert.ok(Number.isSafeInteger(t.seconds)&&t.seconds>=earliestSeconds&&t.seconds<=latestSeconds);
    assert.ok(Number.isInteger(t.nanoseconds)&&t.nanoseconds>=0&&t.nanoseconds<=999999999);present.push(t);
  }
  assert.ok(present.length===0||present.length===3);for(const t of present)assert.deepEqual(t,present[0]);
  if(present.length){
    // A completion can never be a standalone or pre-signature ownership grant.
    assert.ok(rows.slice(11,25).every(row=>row.exists));
    for(const i of [14,22]){const time=readTimestamp(rows[i].data().createdAt),t=present[0];
      assert.ok(t.seconds>time.seconds||(t.seconds===time.seconds&&t.nanoseconds>=time.nanoseconds));}
  }
}
export async function cleanupDailyCompletionFixture({fixture:f,planned,readAll,remove,readTimestamp,earliestSeconds,latestSeconds}){
  const rows=await readAll(f.manifest);validateDailyCompletionRows({fixture:f,planned,rows,readTimestamp,earliestSeconds,latestSeconds});
  let removing=false;
  await cleanupOwnedManifest({manifest:f.manifest,owner:f.owner,read:async p=>{
    const index=f.manifest.indexOf(p);assert.ok(index>=0);const current=await readAll([p]);assert.equal(current.length,1);
    if(removing){assert.equal(current[0].exists,false);return null;}
    assert.equal(current[0].exists,rows[index].exists);if(!current[0].exists)return null;
    assert.deepEqual(current[0].data(),rows[index].data());return {fixtureOwner:f.owner};
  },remove:async p=>{removing=true;return remove(p);}});
}
