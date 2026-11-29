// Actual LOCAL controller/view/workspace/session/pending/write/confirm composition.
// Auth, RPC, DOM and datastore ports are synthetic; NOT browser/HTTP/rules acceptance.
import test from 'node:test';
import assert from 'node:assert/strict';
import {pendingFixture} from './helpers/linked-field-pending-fixture.mjs';
import {serverRecoveryClient} from './helpers/linked-field-server-recovery-client.mjs';
import {pendingUiDomFixture} from './helpers/linked-field-pending-dom-fixture.mjs';
import {createLinkedFieldPendingController} from '../assets/js/linked-field-pending-controller.js';
import {createLinkedFieldPendingDomView} from '../assets/js/linked-field-pending-dom-view.js';
const SUBMIT='submitLinkedEmployeeFieldFormV2',GET='getLinkedFieldPendingV1',PREP='prepareLinkedFieldPendingV1';
function ui(client){
  const dom=pendingUiDomFixture(),view=createLinkedFieldPendingDomView(dom.root);
  let observed={actorUid:'auth-1',projectId:'project-1',formType:'harness-checklist',activation:'enabled',revision:0};
  const controller=createLinkedFieldPendingController({workspace:client.api,getContext:()=>observed,render:view.render,clear:view.clear});
  return {controller,dom,transition(user){
    // Required host ordering: invalidate the UI FIRST, then publish Auth and
    // new context. This explicitly models the integration still required on page.
    observed={...observed,actorUid:user?.uid??null,revision:observed.revision+1};
    controller.reset();client.emit(user);return controller.selectInspection();
  }};
}
test('actual saved-request UI opens a fresh server-backed client and confirms one lost-ack inspection without another submission',async()=>{
  const h=pendingFixture(),body=h.body(),a=serverRecoveryClient(h);a.select(body.formType);
  assert.deepEqual(await a.api.begin(body),{status:'needs-verification'});assert.equal(a.calls.filter(n=>n===SUBMIT).length,1);a.close();
  const rows=structuredClone([...h.f.docs]),fresh=serverRecoveryClient(h);fresh.select(body.formType);
  const f=ui(fresh);assert.equal(fresh.calls.length,0);assert.equal(f.controller.selectInspection(),true);assert.equal(fresh.calls.length,0);
  assert.equal((await f.controller.list()).status,'needs-verification');assert.equal(f.dom.buttons('Open saved request').length,1);
  await f.controller.open(h.id('auth-1',body.idempotencyKey));assert.equal(f.dom.buttons('Verify opened request').length,1);
  assert.equal((await f.controller.confirm()).status,'confirmed');assert.match(f.dom.text(),/Confirmed submission/);
  assert.doesNotMatch(f.dom.text(),/Synthetic inspector|operation|correlation|signature|PRIVATE/);
  assert.equal(fresh.calls.includes(SUBMIT),false);assert.deepEqual([...h.f.docs],rows);
  const path=h.f.targetRows().find(([p])=>p.includes('/fieldForms/'))[0];assert.equal((await fresh.history.load(path.split('/').at(-1))).status,'loaded');
  assert.deepEqual(fresh.visible().documentData,body.boundedFormPayload);
  assert.equal(f.transition(null),false);assert.equal(f.dom.text(),'');assert.equal(fresh.visible(),null);
  assert.equal(f.controller.close(),true);assert.equal(fresh.observers.size,0);assert.deepEqual([...h.f.docs],rows);
});
test('actual UI and current workspace suppress delayed private open across account change while preserving the linked peer empty view',async()=>{
  const h=pendingFixture();h.addPeer();const body=h.body();await h.invoke(PREP,body);
  const entered=Promise.withResolvers(),release=Promise.withResolvers();
  const client=serverRecoveryClient(h,{intercept:async(name,reply)=>{if(name===GET){entered.resolve();await release.promise;}return reply;}});
  const f=ui(client);assert.equal(f.controller.selectInspection(),true);await f.controller.list();
  const retained=f.dom.buttons('Open saved request')[0],pending=f.controller.open(h.id('auth-1',body.idempotencyKey));await entered.promise;
  assert.equal(f.transition({uid:'auth-2'}),true);await f.controller.list();const text=f.dom.text(),calls=client.calls.length;
  assert.equal(f.dom.buttons('Open saved request').length,0);retained.click();assert.equal(client.calls.length,calls);
  release.resolve();assert.deepEqual(await pending,{status:'ignored'});assert.equal(f.dom.text(),text);assert.equal(client.calls.includes(SUBMIT),false);
  assert.equal(f.dom.buttons('Verify opened request').length,0);assert.equal(f.controller.close(),true);assert.equal(client.observers.size,0);
});
test('actual UI cannot turn a lost preparation acknowledgement with no committed submission into confirmation or resending',async()=>{
  const h=pendingFixture(),body=h.body(),a=serverRecoveryClient(h,{lostPrepareAck:true});a.select(body.formType);
  assert.deepEqual(await a.api.begin(body),{status:'needs-verification'});assert.equal(a.calls.includes(SUBMIT),false);a.close();
  const rows=structuredClone([...h.f.docs]),client=serverRecoveryClient(h),f=ui(client);f.controller.selectInspection();
  await f.controller.list();await f.controller.open(h.id('auth-1',body.idempotencyKey));
  assert.equal((await f.controller.confirm()).status,'needs-verification');assert.match(f.dom.text(),/Needs verification/);assert.doesNotMatch(f.dom.text(),/Confirmed submission/);
  assert.equal(client.calls.includes(SUBMIT),false);assert.equal(h.f.targetRows().length,0);assert.deepEqual([...h.f.docs],rows);assert.equal(f.controller.close(),true);
});
