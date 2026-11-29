// Pure scenario orchestration. Synthetic Auth only; no SDK/browser/network imports.
// Native contention credit requires the future backend's independent counters.
import assert from 'node:assert/strict';
import {dailyCompletionRuntimeFixture,validateDailyCompletionRows} from './daily-completion-runtime-fixture.mjs';
import {exerciseDailyRevisionJourney} from './daily-revision-runtime-fixture.mjs';
export {dailyCompletionRuntimeFixture as currentRecoveryFixture,validateDailyCompletionRows as validateCurrentRecoveryRows};
export const CURRENT_RECOVERY_CASES=Object.freeze([
  'signed-original-preserved','parallel-same-request-one-completion','committed-acknowledgement-lost',
  'fresh-service-read-only-confirmation','changed-request-denied','revoked-signer-denied','expired-session-denied','wrong-employee-denied'
]);
export async function exerciseCurrentRecoveryJourney({fixture:f,makeService,readRevision,readOriginal,readCompletions,writeCount,armCompletionOverlap,counters}){
  const original=structuredClone(f.seed.get(f.parentPath)),service=makeService();
  await exerciseDailyRevisionJourney({fixture:f,service,readRevision,writeCount});
  assert.equal(writeCount(),14);
  const revision=await readRevision(),request={auth:f.auth(f.author),data:{...f.completion,
    expectedRevisionFingerprint:revision.signoffRequirement.revisionFingerprint}};
  // Two explicit operations use the SAME request. Never create a retry key.
  // The capture must drop exactly one committed write acknowledgement, not
  // fabricate a pre-commit transport error and call it durable recovery.
  armCompletionOverlap();
  const settled=await Promise.allSettled([service.finalizeRevision(request),makeService().finalizeRevision(request)]);
  const rejected=settled.filter(r=>r.status==='rejected'),accepted=settled.filter(r=>r.status==='fulfilled');
  assert.equal(rejected.length,1);assert.equal(accepted.length,1);
  assert.equal(rejected[0].reason?.code,'permission-denied');
  const expected=accepted[0].value;assert.equal(expected.status,'revision-completed');assert.equal(expected.completionId,f.completionId);
  const c=counters();assert.equal(c.completionWrites,3);assert.equal(c.lostAcknowledgements,1);
  assert.equal(c.completionOperations,2);assert.equal(c.maximumConcurrentCompletionOperations,2);
  assert.equal(c.absentCompletionReaders,2);assert.ok(c.completionAttempts>2,'A native conflict/retry must be observed, not inferred from parallel promises.');
  assert.equal(writeCount(),17);
  const rows=await readCompletions();assert.equal(rows.length,3);const before=structuredClone(rows);
  const recovered=await makeService().reconcileRevisionCompletion(request);
  assert.deepEqual(recovered,expected);assert.deepEqual(await readCompletions(),before);assert.equal(writeCount(),17);
  await assert.rejects(makeService().reconcileRevisionCompletion({...request,data:{...request.data,idempotencyKey:'changed-completion-operation'}}),{code:'permission-denied'});
  const live=f.auths.get(f.attendee);live.disabled=true;
  try{await assert.rejects(makeService().reconcileRevisionCompletion(request),{code:'permission-denied'});}finally{live.disabled=false;}
  await assert.rejects(makeService().reconcileRevisionCompletion({...request,auth:{...request.auth,token:{...request.auth.token,exp:999}}}),{code:'permission-denied'});
  await assert.rejects(makeService().reconcileRevisionCompletion({...request,auth:f.auth(f.attendee)}),{code:'permission-denied'});
  assert.equal(writeCount(),17);assert.deepEqual(await readOriginal(),original);assert.deepEqual(await readRevision(),revision);
  assert.deepEqual(await readCompletions(),before);
  return Object.freeze({cases:CURRENT_RECOVERY_CASES,records:28,serviceCreates:17,completionWrites:3,
    completionAttempts:c.completionAttempts,transactionRetryObserved:true,lostAcknowledgements:1,originalPreserved:true,
    freshServiceConfirmation:true,realAuth:false,realBrowser:false,http:false,cleanup:false});
}
