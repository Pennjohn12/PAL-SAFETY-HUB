import test from 'node:test';
import assert from 'node:assert/strict';
import {sensitiveVaultWorkflowCompositionFixture as fixture} from './helpers/sensitive-vault-workflow-composition-fixture.mjs';

test('actual browser and server policies require independent approval then explicit audited download',async()=>{
  const f=fixture();assert.equal(f.scope.syntheticOnly,true);assert.match(f.scope.serverCandidateState,/INACTIVE/);
  await f.request();assert.equal(f.opened.length,0);assert.equal(f.signed.length,0);
  const pending=f.approvals()[0];assert.equal(pending.state,'pending');assert.equal(pending.requesterUid,'reviewer-1');
  assert.equal(f.calls[0].result.status,'approval-required');assert.equal(f.audits()[0].reason,'second-approval-required');assert.equal(f.audits()[0].decision,'denied');
  f.account('admin-1');await f.queue();assert.match(f.target.innerHTML,new RegExp(pending.id));await f.approve(pending.id);
  assert.equal(f.approvals()[0].state,'approved');assert.equal(f.approvals()[0].approverUid,'admin-1');assert.equal(f.opened.length,0);assert.equal(f.signed.length,0);
  f.account('reviewer-1');await f.request();assert.equal(f.opened.length,1);assert.deepEqual(f.opened[0],['https://example.invalid/synthetic-vault/1','_blank','noopener']);
  assert.equal(f.signed.length,1);assert.equal(f.signed[0].options.queryParams.generation,'123');assert.equal(f.approvals()[0].state,'consumed');
  const allowed=f.audits().filter(row=>row.action==='vault-download'&&row.decision==='allowed');assert.equal(allowed.length,1);assert.equal(allowed[0].actorUid,'reviewer-1');
  assert.equal(f.calls.filter(row=>row.route==='download').length,2);assert.equal(f.calls.filter(row=>row.route==='approve-download').length,1);
  const open=f.events.findIndex(row=>row.kind==='open'),audit=f.events.findLastIndex(row=>row.kind==='commit'&&row.path.startsWith('sensitiveVaultAuditEvents/'));
  assert.ok(audit>=0&&audit<open);assert.doesNotMatch(JSON.stringify(f.audits()),/https:\/\/example.invalid|signedUrl/);f.assertAuditChain();
});

test('self approval and forged Admin UI do not bypass actual independent Admin policy',async()=>{
  for(const who of ['admin-1','reviewer-1']){const f=fixture();f.account(who);const id=f.seedApproval({requesterUid:who==='admin-1'?who:'admin-2',state:'pending'});
    if(who==='reviewer-1')f.spoofAdminUi();await f.approve(id);
    assert.equal(f.calls.length,1);assert.equal(f.calls[0].route,'approve-download');assert.ok(f.calls[0].error);
    assert.equal(f.approvals()[0].state,'pending');assert.equal(f.writes(),0);assert.equal(f.signed.length,0);assert.equal(f.opened.length,0);assert.match(f.messages.join(''),/not confirmed/);
  }
});

test('preapproved records still cannot release unsafe or changed objects through the actual browser request',async()=>{
  for(const change of [f=>{f.rows.get('sensitiveIntakeVaults/intake-1').payrollIdFiles[0].malwareScanStatus='infected';},
    f=>{Object.assign(f.rows.get('sensitiveIntakeVaults/intake-1').payrollIdFiles[0],{falsePositiveReviewRequired:true,falsePositiveApproved:false});},
    f=>{f.objects.get(f.pathFor('intake-1')).generation='124';}]){
    const f=fixture();f.seedApproval();change(f);await f.request();assert.equal(f.calls.length,1);assert.equal(f.calls[0].error.code,'failed-precondition');
    assert.equal(f.signed.length,0);assert.equal(f.opened.length,0);assert.equal(f.approvals()[0].state,'approved');assert.equal(f.audits().length,0);assert.match(f.messages.join(''),/remains locked/);
  }
});

test('current access is rechecked after metadata and after signing before browser URL publication',async()=>{
  for(const phase of ['metadata','sign']){const f=fixture();f.seedApproval();
    if(phase==='metadata')f.afterMetadata(()=>{f.profiles.get('reviewer-1').sensitiveVaultAccess=false;});
    else f.afterSign(()=>{f.users.get('reviewer-1').disabled=true;});
    await f.request();assert.equal(f.calls.length,1);assert.equal(f.calls[0].error.code,'permission-denied');assert.equal(f.opened.length,0);
    assert.equal(f.signed.length,phase==='metadata'?0:1);assert.equal(f.approvals()[0].state,phase==='metadata'?'approved':'consumed');
    // A denied final response does not imply rollback of an earlier audit or
    // approval consumption. This is intentionally not a false no-write claim.
    assert.equal(f.audits().length,phase==='metadata'?0:1);f.assertAuditChain();
  }
});

test('failed actual audit transaction withholds the signed result and does not consume approval',async()=>{
  const f=fixture();f.seedApproval();f.failAudit();await f.request();
  assert.equal(f.signed.length,1);assert.equal(f.opened.length,0);assert.equal(f.audits().length,0);assert.equal(f.rows.has('sensitiveVaultAuditState/head'),false);
  assert.equal(f.approvals()[0].state,'approved');assert.equal(f.calls.length,1);assert.equal(f.calls[0].error.code,'unavailable');
  assert.doesNotMatch(f.messages.join(''),/PRIVATE|synthetic audit failure/);assert.doesNotMatch(JSON.stringify(f.logs),/PRIVATE|synthetic audit failure|https:\/\//);
});

test('actual authorized server reply after account or intake change cannot expose URL or replace newer status',async()=>{
  for(const change of [f=>f.account('admin-1'),f=>f.intake('intake-2')]){
    const f=fixture();f.seedApproval();const held=f.holdReply('download'),old=f.request();await held.ready;
    assert.equal(f.calls[0].result.status,'authorized');assert.equal(f.approvals()[0].state,'consumed');assert.equal(f.signed.length,1);
    change(f);await f.status();const view=f.target.innerHTML,noticeCount=f.messages.length,calls=f.calls.length;
    assert.match(view,/Request Protected Download/);held.release();await old;
    assert.equal(f.target.innerHTML,view);assert.equal(f.messages.length,noticeCount);assert.equal(f.calls.length,calls);assert.equal(f.opened.length,0);f.assertAuditChain();
  }
});

test('committed approval reply after account or intake change cannot refresh over a newer view',async()=>{
  for(const change of [f=>f.account('reviewer-1'),f=>f.intake('intake-2')]){
    const f=fixture();const id=f.seedApproval({requesterUid:'reviewer-1',state:'pending'});f.account('admin-1');
    const held=f.holdReply('approve-download'),old=f.approve(id);await held.ready;assert.equal(f.approvals()[0].state,'approved');
    change(f);await f.status();const view=f.target.innerHTML,noticeCount=f.messages.length,calls=f.calls.length;
    held.release();await old;assert.equal(f.target.innerHTML,view);assert.equal(f.messages.length,noticeCount);assert.equal(f.calls.length,calls);assert.equal(f.opened.length,0);
  }
});

test('lost acknowledgement after actual approval commit remains unconfirmed until explicit readback without resend',async()=>{
  const f=fixture(),id=f.seedApproval({requesterUid:'reviewer-1',state:'pending'});f.account('admin-1');
  const held=f.holdReply('approve-download',{loseAck:true}),pending=f.approve(id);await held.ready;assert.equal(f.approvals()[0].state,'approved');held.release();await pending;
  assert.equal(f.calls.length,1);assert.equal(f.opened.length,0);assert.match(f.messages.join(''),/not confirmed/);assert.doesNotMatch(f.messages.join(''),/PRIVATE|rollback|Independent approval recorded/);
  await f.queue();assert.equal(f.calls.length,2);assert.equal(f.calls.filter(row=>row.route==='approve-download').length,1);assert.match(f.target.innerHTML,/No pending/);assert.equal(f.approvals()[0].state,'approved');f.assertAuditChain();
});
