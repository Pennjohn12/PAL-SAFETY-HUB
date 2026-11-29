// Current saved-page mount + helper with injected modeled callable replies.
// No browser, SDK, external service or native runtime is executed.
import test from 'node:test';
import assert from 'node:assert/strict';
import {sensitiveDocumentJourneyAppFixture as fixture} from './helpers/sensitive-document-journey-app-fixture.mjs';

for(const [label,change]of [
  ['Firebase User replacement',f=>{f.browser.auth.currentUser={...f.browser.auth.currentUser};}],
  ['page account replacement',f=>{f.browser.currentUser={...f.browser.currentUser};}]
])test(`same-UID ${label} before delayed settlement must not open signed URL`,async()=>{
  const f=fixture();await f.upload();f.scan('clean');await f.status();f.seedApproval();
  const held=f.holdReply('download'),pending=f.request();await held.ready;
  // The auth observer need not have run yet. Equal UID is not identity of the
  // captured session object; do not fabricate a token-generation increment.
  change(f);const before=f.updates.length;held.release();await pending;
  assert.equal(f.opened.length,0,'a replacement session must discard the old authorization');
  assert.equal(f.updates.length,before,'stale settlement must not publish success');
});

for(const property of ['currentUser','auth.currentUser']) for(const route of ['status','queue','approve-download'])
test(`same-UID ${property} replacement discards delayed ${route} render and publication`,async()=>{
  const f=fixture();await f.upload();f.scan('clean');
  const id=f.seedApproval({state:'pending'});f.account('admin-1');await f.status();await f.queue();
  const held=f.holdReply(route),pending=route==='status'?f.status():route==='queue'?f.queue():f.approve(id);await held.ready;
  if(property==='currentUser')f.browser.currentUser={...f.browser.currentUser};
  else f.browser.auth.currentUser={...f.browser.auth.currentUser};
  const before=f.updates.length,view=f.target.innerHTML;held.release();await pending;
  assert.equal(f.updates.length,before);assert.equal(f.target.innerHTML,view);assert.equal(f.opened.length,0);
});
