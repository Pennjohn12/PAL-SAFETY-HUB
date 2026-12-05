import test from 'node:test';
import assert from 'node:assert/strict';
import {hostRuntimeFixture,deferred} from './helpers/sensitive-payroll-review-host-runtime-fixture.mjs';

function closed(n){
  assert.equal(n.root.hidden,true);assert.equal(n.root.isConnected,false);
  assert.equal(n.private.hidden,true);assert.equal(n.private.textContent,'');
  assert.equal(n.button.disabled,true);assert.equal(n.status.textContent,'Review unavailable.');
  for(const node of [n.project,n.payroll,n.purpose,n.button])for(const handlers of node.listeners.values())assert.equal(handlers.size,0);
}
const records=p=>structuredClone([...p.f.docs].filter(([path])=>!path.startsWith('sensitiveVaultAudit')));
async function pendingReview(p){
  const entered=deferred(),release=deferred();p.afterResponse(()=>{entered.resolve();return release.promise;});
  const n=await p.fill(),completion=n.button.fire('click');await entered.promise;
  assert.equal(p.counts.rpc,1);assert.equal(p.f.audits().length,1);assert.equal(p.f.audits()[0].decision,'allowed');
  assert.equal(n.private.textContent,'');assert.equal(n.button.disabled,true);
  return {n,completion,release};
}

test('actual navigation and signout scrub real pending panel before runtime reply; never remount or replay',async()=>{
  for(const reason of ['showView','logout','pagehide','popstate']){
    const p=hostRuntimeFixture(),before=records(p);p.open();
    assert.equal(p.observers.length,1);assert.equal(p.counts.rpc,0);
    const {n,completion,release}=await pendingReview(p);const signoutDone=deferred();let logout,signoutCalls=0;
    if(reason==='showView')p.showView('view-projects');
    else if(reason==='logout'){
      p.signout(auth=>{assert.equal(auth,p.auth);closed(n);assert.equal(p.host.hidden,true);assert.equal(p.counts.stops,1);signoutCalls++;return signoutDone.promise;});
      logout=p.logout();assert.equal(signoutCalls,1);
    }else p.dispatch(reason);
    closed(n);assert.equal(p.host.hidden,true);assert.equal(p.host.children.length,0);assert.equal(p.counts.stops,1);
    release.resolve();await completion;signoutDone.resolve();if(logout)await logout;
    closed(n);assert.equal(p.host.children.length,0);assert.equal(p.counts.rpc,1);assert.equal(p.observers.length,1);
    assert.equal(p.f.audits().length,1);assert.deepEqual(records(p),before);
    await n.button.fire('click');assert.equal(p.counts.rpc,1);p.close();assert.equal(p.counts.stops,1);
  }
});

test('stale actual runtime completion after explicit host remount cannot clear newer private panel',async()=>{
  const p=hostRuntimeFixture(),before=records(p);p.open();const old=await pendingReview(p);
  p.dispatch('popstate');closed(old.n);p.open();const newer=await p.fill();
  assert.equal(p.observers.length,2);assert.equal(p.counts.stops,1);assert.equal(p.counts.rpc,1);
  p.afterResponse(async()=>{});await newer.button.fire('click');
  assert.equal(newer.private.hidden,false);assert.match(newer.private.textContent,/SSN last four 0000/);
  const text=newer.private.textContent,status=newer.status.textContent,root=p.host.children[0];
  old.release.resolve();await old.completion;
  closed(old.n);assert.equal(p.host.hidden,false);assert.equal(p.host.children[0],root);
  assert.equal(newer.private.hidden,false);assert.equal(newer.private.textContent,text);assert.equal(newer.status.textContent,status);
  assert.equal(newer.button.disabled,false);assert.equal(p.counts.rpc,2);assert.equal(p.counts.stops,1);
  assert.deepEqual(p.f.audits().map(row=>row.decision),['allowed','allowed']);assert.deepEqual(records(p),before);
  assert.notEqual(p.requests[0].correlationId,p.requests[1].correlationId);
  p.close();closed(newer);assert.equal(p.counts.stops,2);
});

test('real observer registration and teardown reentry displace old construction without losing newer panel',async()=>{
  for(const boundary of ['registration','unsubscribe']){
    const p=hostRuntimeFixture();let nested=false,old;
    if(boundary==='registration')p.onRegister(()=>{if(!nested){nested=true;p.open();}});
    else{p.open();old=await p.fill();await old.button.fire('click');p.onStop(()=>{if(!nested){nested=true;p.open();}});}
    if(boundary==='registration')p.open();else p.close();
    assert.equal(nested,true);assert.equal(p.host.hidden,false);assert.equal(p.host.children.length,1);
    assert.equal(p.observers.length,2);assert.deepEqual(p.observers.map(row=>row.stops),[1,0]);
    assert.equal(p.counts.stops,1);assert.equal(p.counts.rpc,boundary==='registration'?0:1);
    if(old)closed(old);
    const n=await p.fill();assert.equal(n.private.textContent,'');await n.button.fire('click');
    assert.equal(n.private.hidden,false);assert.match(n.private.textContent,/SSN last four 0000/);
    p.close();closed(n);assert.deepEqual(p.observers.map(row=>row.stops),[1,1]);
  }
});

function activeView(p,id){
  for(const name of ['view-detail','view-projects','view-login'])
    assert.equal(p.elements[name].classList.contains('active'),name===id,name);
}
function settledWithoutReplay(p,n,before){
  closed(n);assert.equal(p.counts.rpc,1);assert.equal(p.f.audits().length,1);
  assert.equal(p.f.audits()[0].decision,'allowed');assert.deepEqual(records(p),before);
}

test('completed synthetic signout reaches actual login navigation while late audited reply stays scrubbed',async()=>{
  const p=hostRuntimeFixture(),before=records(p);p.open();const old=await pendingReview(p);
  const signoutDone=deferred();let calls=0;
  p.signout(auth=>{assert.equal(auth,p.auth);closed(old.n);calls++;return signoutDone.promise;});
  const logout=p.logout();assert.equal(calls,1);closed(old.n);activeView(p,'view-detail');
  assert.equal(p.host.hidden,true);assert.equal(p.host.children.length,0);assert.equal(p.counts.stops,1);
  p.change(null);p.setPageUser(null);signoutDone.resolve();await logout;
  activeView(p,'view-login');assert.equal(p.auth.currentUser,null);
  p.open();assert.equal(p.observers.length,1);assert.equal(p.host.children.length,0);
  old.release.resolve();await old.completion;await old.n.button.fire('click');
  activeView(p,'view-login');settledWithoutReplay(p,old.n,before);
  assert.equal(p.host.hidden,true);assert.equal(p.host.children.length,0);assert.equal(p.counts.stops,1);
});

test('delayed or rejected old signout cannot replace a newer account view or revive a private response',async()=>{
  for(const outcome of ['resolved','rejected'])for(const newerAccount of [false,true]){
    const p=hostRuntimeFixture(),before=records(p);p.open();const old=await pendingReview(p);
    const signoutDone=deferred(),failure=Error('PRIVATE synthetic signout failure');
    p.signout(async()=>{await signoutDone.promise;if(outcome==='rejected')throw failure;});
    const logout=p.logout();
    // Observe rejection immediately, preserving original exception identity without
    // exposing it as panel text. This fixture is not a Firebase signout claim.
    const observed=logout.then(()=>({status:'resolved'}),error=>({status:'rejected',error}));
    closed(old.n);assert.equal(p.host.children.length,0);assert.equal(p.counts.stops,1);
    p.showView('view-projects');let newer;
    if(newerAccount){
      p.change('synthetic-reviewer-B');p.setPageUser(p.auth.currentUser);
      p.showView('view-detail');p.open();newer=await p.fill();
      assert.equal(p.observers.length,2);assert.equal(p.host.hidden,false);
      assert.equal(newer.private.textContent,'');assert.equal(p.counts.rpc,1);
    }
    const root=p.host.children[0],status=newer?.status.textContent;
    old.release.resolve();await old.completion;signoutDone.resolve();
    const result=await observed;assert.equal(result.status,outcome);
    if(outcome==='rejected')assert.equal(result.error,failure);
    activeView(p,newerAccount?'view-detail':'view-projects');settledWithoutReplay(p,old.n,before);
    assert.equal(p.counts.stops,1);assert.equal(p.host.children[0],root);
    if(newer){
      assert.equal(p.host.hidden,false);assert.equal(newer.root.isConnected,true);assert.equal(newer.root.hidden,false);
      assert.equal(newer.private.hidden,true);assert.equal(newer.private.textContent,'');assert.equal(newer.status.textContent,status);
      assert.equal(newer.button.disabled,false);p.close();closed(newer);assert.equal(p.counts.stops,2);
    }else{assert.equal(p.host.hidden,true);assert.equal(p.host.children.length,0);}
  }
});

test('overlapping actual logout generations allow only the current completion to navigate to login',async()=>{
  for(const order of ['older-first','newer-first']){
    const p=hostRuntimeFixture(),before=records(p);p.open();const old=await pendingReview(p);
    const signouts=[deferred(),deferred()];let calls=0;
    p.signout(()=>signouts[calls++].promise);
    const first=p.logout(),second=p.logout();assert.equal(calls,2);
    closed(old.n);assert.equal(p.counts.stops,1);assert.equal(p.host.children.length,0);
    p.change(null);p.setPageUser(null);
    if(order==='older-first'){
      signouts[0].resolve();await first;activeView(p,'view-detail');
      signouts[1].resolve();await second;activeView(p,'view-login');
    }else{
      signouts[1].resolve();await second;activeView(p,'view-login');
      p.showView('view-projects');signouts[0].resolve();await first;activeView(p,'view-projects');
    }
    old.release.resolve();await old.completion;await old.n.button.fire('click');
    activeView(p,order==='older-first'?'view-login':'view-projects');settledWithoutReplay(p,old.n,before);
    assert.equal(p.host.hidden,true);assert.equal(p.host.children.length,0);
    assert.equal(p.counts.stops,1);assert.equal(p.observers.length,1);
  }
});
