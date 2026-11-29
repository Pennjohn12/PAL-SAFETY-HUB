// Real LOCAL host/controller/view/workspace policies, synthetic Auth/DOM/RPC/DB.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createLinkedFieldPendingHost} from '../assets/js/linked-field-pending-host.js';
import {pendingFixture} from './helpers/linked-field-pending-fixture.mjs';
import {serverRecoveryClient} from './helpers/linked-field-server-recovery-client.mjs';
import {pendingUiDomFixture} from './helpers/linked-field-pending-dom-fixture.mjs';
const PREP='prepareLinkedFieldPendingV1',SUBMIT='submitLinkedEmployeeFieldFormV2',GET='getLinkedFieldPendingV1';
function setup(h=pendingFixture(),clientOptions={},dom=pendingUiDomFixture()){
  const client=serverRecoveryClient(h,clientOptions);
  const options={root:dom.root,auth:client.auth,workspace:client.api,readActivationMode:client.readActivationMode,
    onAuthStateChanged:(auth,next,error)=>{assert.equal(auth,client.auth);const o={next,error};client.observers.add(o);next(auth.currentUser);return()=>client.observers.delete(o);}};
  const host=createLinkedFieldPendingHost(options),select=()=>host.selectInspection({projectId:'project-1',formType:'harness-checklist'});
  return {h,client,dom,host,options,select};
}
test('inactive observed-Auth host requires explicit selection/actions and completes actual local saved-request confirmation without resending',async()=>{
  const h=pendingFixture(),a=serverRecoveryClient(h);a.select(h.body().formType);await a.api.begin(h.body());a.close();
  const f=setup(h);assert.equal(f.client.calls.length,0);assert.equal(f.client.observers.size,3);assert.equal(f.select(),true);assert.equal(f.client.calls.length,0);
  await f.host.list();await f.host.open(h.id('auth-1',h.body().idempotencyKey));assert.equal((await f.host.confirm()).status,'confirmed');
  assert.match(f.dom.text(),/Confirmed submission/);assert.doesNotMatch(f.dom.text(),/Synthetic inspector/);assert.equal(f.client.calls.includes(SUBMIT),false);
  f.client.emit(null);assert.equal(f.dom.text(),'');assert.equal((await f.host.list()).status,'ignored');
  assert.equal(f.host.close(),true);assert.equal(f.host.close(),true);assert.equal(f.client.observers.size,0);
});
test('every observed Auth event including same-UID and A-B-A clears controls and requires fresh explicit selection without auto RPC',async()=>{
  const f=setup();f.h.addPeer();await f.h.invoke(PREP,f.h.body());f.select();await f.host.list();
  const old=f.dom.buttons('Open saved request')[0],count=f.client.calls.length;
  for(const uid of ['auth-1','auth-2','auth-1']){
    f.client.emit({uid});assert.equal(f.dom.text(),'');old.click();assert.deepEqual(await f.host.list(),{status:'ignored'});assert.equal(f.client.calls.length,count);
  }assert.equal(f.select(),true);assert.equal(f.client.calls.length,count);await f.host.list();assert.equal(f.dom.buttons('Open saved request').length,1);f.host.close();
});
test('observed account switching invalidates an actual delayed server read before newer peer UI can be changed',async()=>{
  const h=pendingFixture();h.addPeer();await h.invoke(PREP,h.body());const entered=Promise.withResolvers(),release=Promise.withResolvers();
  const f=setup(h,{intercept:async(name,reply)=>{if(name===GET){entered.resolve();await release.promise;}return reply;}});f.select();await f.host.list();
  const pending=f.host.open(h.id('auth-1',h.body().idempotencyKey));await entered.promise;f.client.emit({uid:'auth-2'});
  assert.equal(f.select(),true);await f.host.list();const text=f.dom.text();release.resolve();assert.deepEqual(await pending,{status:'ignored'});
  assert.equal(f.dom.text(),text);assert.equal(f.dom.buttons('Verify opened request').length,0);assert.equal(f.client.calls.includes(SUBMIT),false);f.host.close();
});
test('activation transition closes the dedicated workspace and observer and never silently re-enables requests',async()=>{
  const f=setup();f.select();f.client.disable();assert.equal(f.host.activationChanged(),true);assert.equal(f.client.observers.size,0);
  assert.equal(f.select(),false);assert.deepEqual(await f.host.list(),{status:'ignored'});assert.equal(f.client.calls.length,0);assert.equal(f.host.close(),true);
});
test('failed lifecycle clearing remains unavailable until an explicit successful reset without needing another Auth callback',async()=>{
  const f=setup();f.select();f.dom.hooks.replace=()=>{throw Error('PRIVATE DOM');};f.client.emit({uid:'auth-1'});
  const count=f.client.calls.length;assert.equal(f.select(),false);assert.deepEqual(await f.host.list(),{status:'ignored'});
  delete f.dom.hooks.replace;assert.equal(f.host.reset(),true);assert.equal(f.dom.text(),'');assert.equal(f.select(),true);
  await f.host.list();assert.equal(f.client.calls.length,count+1);f.host.close();
});
test('dedicated root ownership refuses a second live host and a retired host cannot clear its successor',async()=>{
  const f=setup();f.select();assert.throws(()=>createLinkedFieldPendingHost(f.options),/^Error: FIELD_PENDING_HOST_UNAVAILABLE$/);
  assert.equal(f.client.observers.size,3);assert.equal(f.host.close(),true);
  const next=setup(pendingFixture(),{},f.dom);assert.equal(next.select(),true);const text=next.dom.text();
  assert.equal(f.host.close(),true);assert.equal(next.dom.text(),text);assert.equal(next.client.observers.size,3);next.host.close();
});
test('mismatched observed/current UID or silent live-UID drift cannot dispatch or retain prior metadata',async()=>{
  const f=setup();f.select();f.client.auth.currentUser={uid:'unobserved-user'};assert.deepEqual(await f.host.list(),{status:'ignored'});
  assert.equal(f.client.calls.length,0);assert.equal(f.dom.text(),'');f.host.close();
  const h=pendingFixture(),client=serverRecoveryClient(h),dom=pendingUiDomFixture();
  const host=createLinkedFieldPendingHost({root:dom.root,auth:client.auth,workspace:client.api,readActivationMode:()=> 'enabled',
    onAuthStateChanged:(_a,next)=>{next({uid:'wrong-observed-user'});return()=>{};}});
  assert.equal(host.selectInspection({projectId:'project-1',formType:'harness-checklist'}),false);assert.deepEqual(await host.list(),{status:'ignored'});assert.equal(client.calls.length,0);host.close();
});
test('selector materialization reentry cannot clear a newer selection and disabled construction never subscribes',async()=>{
  const f=setup();let once=true;
  const input=new Proxy({projectId:'project-1',formType:'harness-checklist'},{ownKeys:t=>{if(once){once=false;assert.equal(f.host.selectInspection({projectId:'project-1',formType:'ppe-inspection-checklist'}),true);}return Reflect.ownKeys(t);}});
  assert.equal(f.host.selectInspection(input),false);assert.equal((await f.host.list()).status,'needs-verification');assert.equal(f.client.calls.length,1);f.host.close();
  const h=pendingFixture(),client=serverRecoveryClient(h);let subscribed=0;
  assert.throws(()=>createLinkedFieldPendingHost({root:pendingUiDomFixture().root,auth:client.auth,workspace:client.api,readActivationMode:()=> 'disabled',
    onAuthStateChanged:()=>{subscribed++;return()=>{};}}),/^Error: FIELD_PENDING_HOST_UNAVAILABLE$/);
  assert.equal(subscribed,0);assert.equal(client.calls.length,0);client.close();
});

test('host construction contains hostile option/root callbacks and observer registration failures without leaking or retaining owned resources',()=>{
  const h=pendingFixture(),client=serverRecoveryClient(h),dom=pendingUiDomFixture();
  const options={root:dom.root,auth:client.auth,workspace:client.api,readActivationMode:()=> 'enabled',onAuthStateChanged:()=>()=>{}};
  const root={get nodeType(){throw Error('PRIVATE_ROOT');}};
  assert.throws(()=>createLinkedFieldPendingHost({...options,root}),/^Error: FIELD_PENDING_HOST_UNAVAILABLE$/);
  assert.throws(()=>createLinkedFieldPendingHost({...options,onAuthStateChanged:()=>{throw Error('PRIVATE_OBSERVER');}}),/^Error: FIELD_PENDING_HOST_UNAVAILABLE$/);
  assert.equal(client.observers.size,0);assert.equal(client.calls.length,0);
  const next=setup(pendingFixture(),{},dom);assert.equal(next.select(),true);next.host.close();
});

test('failed observer disposal remains false and is never retried while all usable controls and workspace observers are retired',async()=>{
  const h=pendingFixture(),client=serverRecoveryClient(h),dom=pendingUiDomFixture();let disposed=0;
  const host=createLinkedFieldPendingHost({root:dom.root,auth:client.auth,workspace:client.api,readActivationMode:()=> 'enabled',
    onAuthStateChanged:(_a,next,error)=>{const o={next,error};client.observers.add(o);next(client.auth.currentUser);return()=>{disposed++;client.observers.delete(o);throw Error('PRIVATE_DISPOSE');};}});
  assert.equal(host.selectInspection({projectId:'project-1',formType:'harness-checklist'}),true);
  const old=dom.buttons('List saved requests')[0];assert.equal(host.close(),false);assert.equal(host.close(),false);old.click();
  assert.deepEqual(await host.list(),{status:'ignored'});assert.equal(client.calls.length,0);assert.equal(client.observers.size,0);assert.equal(disposed,1);assert.equal(dom.text(),'');
});
