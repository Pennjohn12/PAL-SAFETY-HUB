import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {panelRuntimeFixture} from './helpers/sensitive-payroll-review-panel-runtime-fixture.mjs';
const decisions=p=>p.f.audits().map(event=>event.decision);
const empty=n=>{assert.equal(n.private.hidden,true);assert.equal(n.private.textContent,'');assert.equal(n.button.disabled,false);assert.equal(n.status.textContent,'Review unavailable.');};
const protectedBefore=p=>structuredClone([...p.f.docs].filter(([path])=>!path.startsWith('sensitiveVaultAudit')));

test('panel to source-pinned runtime callable produces only explicit protected review with minimized chained audit',async()=>{
  const p=panelRuntimeFixture(),before=protectedBefore(p),panel=p.make(),n=await p.fill();
  assert.equal(p.counts.registrations,1);assert.equal(p.counts.browserProviders,0);assert.equal(p.counts.rpc,0);assert.equal(p.counts.adminProviders,0);assert.equal(p.f.writes(),0);
  assert.deepEqual(Object.keys(panel),['close']);assert.deepEqual(await n.button.fire('click'),[undefined]);
  assert.equal(p.counts.rpc,1);assert.ok(p.counts.adminProviders>0);assert.equal(p.results.length,1);
  assert.deepEqual(p.results[0],{status:'payroll-review-ready',keys:['status','record'],id:'payroll-1'});
  assert.equal(n.private.hidden,false);assert.match(n.private.textContent,/SSN last four 0000/);assert.equal(n.status.textContent,'Review request completed.');
  assert.deepEqual(decisions(p),['allowed']);assert.equal(p.f.writes(),2);assert.deepEqual(protectedBefore(p),before);
  const event=p.f.audits()[0];assert.equal(event.actorUid,p.f.uid);assert.equal(event.objectPath,'sensitivePayrollForms/payroll-1');assert.equal(event.correlationId,p.requests[0].correlationId);
  assert.equal(event.reason,'purpose-sha256:'+createHash('sha256').update(p.requests[0].purpose).digest('hex'));
  assert.equal(p.f.docs.get('sensitiveVaultAuditState/head').eventHash,event.eventHash);
  assert.doesNotMatch(JSON.stringify(event),/Synthetic payroll processing|0000|Synthetic Worker|protected notes|factor-1/);panel.close();
});

test('current entitlement disable and MFA/session expiry deny through actual runtime with policy-specific audit behavior',async()=>{
  for(const reason of ['entitlement','profile-disable','account-disable','mfa-expired','session-expired']){
    const p=panelRuntimeFixture(),panel=p.make(),n=await p.fill();await n.button.fire('click');const before=structuredClone(p.f.audits());
    if(reason==='entitlement')p.f.profile.sensitiveVaultAccess=false;
    if(reason==='profile-disable')p.f.profile.disabled=true;
    if(reason==='account-disable')p.f.user.disabled=true;
    if(reason==='mfa-expired')p.f.auth.token.auth_time=600;
    if(reason==='session-expired')p.f.auth.token.exp=999;
    const records=protectedBefore(p);await n.button.fire('click');empty(n);
    assert.equal(p.counts.rpc,2);assert.equal(p.results.length,1);assert.deepEqual(p.errors,[{message:'Protected payroll is unavailable.',code:'permission-denied'}]);
    const canAudit=!['account-disable','session-expired'].includes(reason);
    assert.deepEqual(decisions(p),canAudit?['allowed','denied']:['allowed'],reason);assert.deepEqual(p.f.audits()[0],before[0]);assert.deepEqual(protectedBefore(p),records);
    await Promise.resolve();assert.equal(p.counts.rpc,2);panel.close();
  }
});

test('entitlement withdrawal after first authorization reaches second server check before allowed audit commit',async()=>{
  const p=panelRuntimeFixture(),panel=p.make(),n=await p.fill();await n.button.fire('click');let changed=false;
  p.f.onRead(path=>{if(path==='sensitivePayrollForms/payroll-1'&&!changed){changed=true;p.f.profile.sensitiveVaultAccess=false;}});
  await n.button.fire('click');empty(n);assert.equal(changed,true);assert.deepEqual(decisions(p),['allowed','denied']);assert.equal(p.results.length,1);assert.equal(p.counts.rpc,2);panel.close();
});

test('post-commit current account or entitlement denial preserves allowed audit but withholds contents',async()=>{
  for(const reason of ['entitlement','account-disable']){
    const p=panelRuntimeFixture(),panel=p.make(),n=await p.fill();await n.button.fire('click');let changed=false;
    p.f.onSettled(staged=>{if(staged.length&&!changed){changed=true;if(reason==='entitlement')p.f.profile.sensitiveVaultAccess=false;else p.f.user.disabled=true;}});
    await n.button.fire('click');empty(n);assert.equal(changed,true);assert.equal(p.results.length,1);
    assert.deepEqual(decisions(p),reason==='entitlement'?['allowed','allowed','denied']:['allowed','allowed']);assert.equal(p.counts.rpc,2);
    // Recover only after synthetic authoritative state is restored and a new click.
    p.f.profile.sensitiveVaultAccess=true;p.f.user.disabled=false;p.f.onSettled(null);assert.equal(n.private.textContent,'');assert.equal(p.counts.rpc,2);
    await n.button.fire('click');assert.equal(n.private.hidden,false);assert.equal(p.counts.rpc,3);panel.close();
  }
});

test('lost reply after actual audit commit never becomes delivery evidence and requires a fresh explicit attempt',async()=>{
  const p=panelRuntimeFixture(),panel=p.make(),n=await p.fill();const before=protectedBefore(p);
  p.afterResponse(()=>{throw Error('PRIVATE synthetic lost acknowledgement');});await n.button.fire('click');empty(n);
  assert.deepEqual(decisions(p),['allowed']);assert.equal(p.results.length,1);assert.equal(p.counts.rpc,1);assert.deepEqual(protectedBefore(p),before);
  const committed=structuredClone(p.f.audits()[0]);p.afterResponse(async()=>{});await Promise.resolve();assert.equal(p.counts.rpc,1);assert.equal(n.private.textContent,'');
  await n.button.fire('click');assert.equal(n.private.hidden,false);assert.equal(p.counts.rpc,2);assert.deepEqual(decisions(p),['allowed','allowed']);assert.deepEqual(p.f.audits()[0],committed);
  assert.notEqual(p.requests[0].correlationId,p.requests[1].correlationId);assert.deepEqual(protectedBefore(p),before);panel.close();
});

test('account change after runtime authorization and audit suppresses delivery and never replays automatically',async()=>{
  const p=panelRuntimeFixture(),panel=p.make(),n=await p.fill();p.afterResponse(()=>p.change('synthetic-reviewer-B'));
  await n.button.fire('click');empty(n);assert.equal(p.results.length,1);assert.deepEqual(decisions(p),['allowed']);assert.equal(p.counts.rpc,1);
  p.afterResponse(async()=>{});p.change(p.f.uid);assert.equal(p.counts.rpc,1);assert.equal(n.private.textContent,'');
  await n.button.fire('click');assert.equal(p.counts.rpc,2);assert.equal(n.private.hidden,false);assert.deepEqual(decisions(p),['allowed','allowed']);panel.close();
});

test('panel runtime binding refuses wrong browser app project mode or mapped route before backend access',async()=>{
  for(const reason of ['app','project','browser-disabled','route']){
    const p=panelRuntimeFixture();
    if(reason==='app')p.auth.app={};if(reason==='project')p.browserApp.options.projectId='pal-safety-hub';if(reason==='browser-disabled')p.browserMode('disabled');
    if(reason!=='route'){
      assert.throws(()=>p.make(),/^Error: PAYROLL_REVIEW_UNAVAILABLE$/);assert.equal(p.counts.browserProviders,0);
    }else{
      p.route('wrong-route');const panel=p.make(),n=await p.fill();await n.button.fire('click');empty(n);assert.equal(p.counts.browserProviders,1);panel.close();
    }
    assert.equal(p.counts.rpc,0);assert.equal(p.counts.adminProviders,0);assert.equal(p.f.writes(),0);
  }
});

test('independently disabled runtime and drifted server project refuse at callable gate before Admin providers',async()=>{
  for(const reason of ['disabled','project']){
    const p=panelRuntimeFixture(),panel=p.make(),n=await p.fill();if(reason==='disabled')p.serverMode('disabled');else p.adminApp.options.projectId='pal-safety-hub';
    await n.button.fire('click');empty(n);assert.equal(p.counts.rpc,1);assert.equal(p.counts.adminProviders,0);assert.equal(p.f.writes(),0);
    assert.deepEqual(p.errors,[{message:'Protected payroll is unavailable.',code:reason==='disabled'?'failed-precondition':'permission-denied'}]);panel.close();
  }
});
