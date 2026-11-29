import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require=createRequire(import.meta.url);
const {createSharedAuthMutationCoordinator}=require('../assets/js/security/shared-auth-mutation-coordinator.js');
function deferred() {
  let resolve,reject;
  const promise=new Promise((yes,no)=>{resolve=yes;reject=no;});
  return {promise,resolve,reject};
}
function pair(user=null) {
  const auth={currentUser:user};
  return {auth,coordinator:createSharedAuthMutationCoordinator(auth)};
}

test('one exact Auth instance has one coordinator; other Auth instances are independent', async()=>{
  const a=pair();const b=pair();
  assert.equal(createSharedAuthMutationCoordinator(a.auth),a.coordinator);
  assert.notEqual(a.coordinator,b.coordinator);
  const pending=deferred();
  const first=a.coordinator.start('sign-in',()=>pending.promise);
  assert.equal(first.decision,'STARTED');
  assert.equal(a.coordinator.start('register',async()=>{}).decision,'BUSY');
  assert.equal(b.coordinator.start('sign-in',async()=>{}).decision,'STARTED');
  pending.resolve();
  assert.equal((await first.promise).decision,'SETTLED_NO_AUTHORITY');
});

test('UI timeout and cancel never release a still-running sign-in or start another', async()=>{
  const {auth,coordinator}=pair();
  const pending=deferred();
  const run=coordinator.start('sign-in',()=>pending.promise);
  const uiTimeout=Promise.race([run.promise,new Promise(resolve=>setTimeout(()=>resolve('UI_TIMEOUT'),0))]);
  assert.equal(await uiTimeout,'UI_TIMEOUT');
  assert.equal(coordinator.start('register',async()=>{}).decision,'BUSY');
  assert.equal(run.cancel(),true);
  assert.equal(coordinator.start('sign-out',async()=>{}).decision,'BUSY');
  auth.currentUser={uid:'late-sign-in'};
  coordinator.observeAuthChange(auth.currentUser);
  pending.resolve();
  assert.equal((await run.promise).decision,'STALE');
  assert.equal(coordinator.start('sign-out',async()=>{}).decision,'STARTED');
});

test('observer snapshots fail across A to B and A to B to A even with same object',()=>{
  const a={uid:'same'};const b={uid:'other'};
  const {auth,coordinator}=pair(a);
  const old=coordinator.snapshot();
  assert.equal(coordinator.isCurrent(old),true);
  auth.currentUser=b;
  assert.equal(coordinator.isCurrent(old),false);
  assert.equal(coordinator.observeAuthChange(b),true);
  const middle=coordinator.snapshot();
  auth.currentUser=a;
  coordinator.observeAuthChange(a);
  assert.equal(coordinator.isCurrent(old),false);
  assert.equal(coordinator.isCurrent(middle),false);
  assert.equal(coordinator.isCurrent(coordinator.snapshot()),true);
  assert.equal(coordinator.isCurrent({generation:2,user:a}),false);
});

test('same UID but distinct User object invalidates a read and an old callback',()=>{
  const a={uid:'same'};const replacement={uid:'same'};
  const {auth,coordinator}=pair(a);
  const old=coordinator.snapshot();
  auth.currentUser=replacement;
  assert.equal(coordinator.isCurrent(old),false);
  assert.equal(coordinator.observeAuthChange(a),false);
  assert.equal(coordinator.snapshot(),null);
  assert.equal(coordinator.observeAuthChange(replacement),true);
  assert.equal(coordinator.isCurrent(old),false);
});

test('a profile read started for A cannot publish after account B arrives', async()=>{
  const a={uid:'a'};const b={uid:'b'};
  const {auth,coordinator}=pair(a);
  const captured=coordinator.snapshot();
  const profileRead=deferred();
  const display=profileRead.promise.then(profile=>coordinator.isCurrent(captured) ? profile : null);
  auth.currentUser=b;
  coordinator.observeAuthChange(b);
  profileRead.resolve({role:'admin'});
  assert.equal(await display,null);
});

test('active continuation and cleanup deny A to B before observation and A to B to A', async()=>{
  const a={uid:'a'};const b={uid:'b'};
  const {auth,coordinator}=pair(a);
  const gate=deferred();let workContext;let cleanupSafe;
  const run=coordinator.start('reauth',async context=>{
    workContext=context;
    await gate.promise;
  },async context=>{cleanupSafe=context.isStartUserCurrent();});
  assert.equal(workContext.isOwned(),true);
  auth.currentUser=b;
  assert.equal(workContext.isOwned(),false);
  coordinator.observeAuthChange(b);
  auth.currentUser=a;
  coordinator.observeAuthChange(a);
  assert.equal(workContext.isOwned(),false);
  gate.resolve();
  assert.equal((await run.promise).decision,'STALE');
  assert.equal(cleanupSafe,false);
});

test('same UID replacement is not the exact flow user for work or cleanup', async()=>{
  const a={uid:'same'};const replacement={uid:'same'};
  const {auth,coordinator}=pair(a);
  const gate=deferred();let workContext;let cleanupSafe;
  const run=coordinator.start('mfa-enroll',async context=>{
    workContext=context;
    await gate.promise;
  },async context=>{cleanupSafe=context.isStartUserCurrent();});
  auth.currentUser=replacement;
  assert.equal(workContext.isOwned(),false);
  gate.resolve();
  assert.equal((await run.promise).decision,'STALE');
  assert.equal(cleanupSafe,false);
});

test('a pending cleanup owns the lane and its old finalizer cannot overlap new work', async()=>{
  const {coordinator}=pair();
  const cleanupGate=deferred();
  const first=coordinator.start('sign-in',async()=>{},()=>cleanupGate.promise);
  assert.equal(coordinator.start('register',async()=>{}).decision,'BUSY');
  cleanupGate.resolve();
  assert.equal((await first.promise).decision,'SETTLED_NO_AUTHORITY');
  const secondGate=deferred();
  const second=coordinator.start('register',()=>secondGate.promise);
  assert.equal(second.decision,'STARTED');
  assert.equal(first.cancel(),false);
  assert.equal(coordinator.start('sign-out',async()=>{}).decision,'BUSY');
  secondGate.resolve();
  await second.promise;
});

test('effect rejection has a fixed safe result, cleanup still runs, and lane recovers', async()=>{
  const {coordinator}=pair();let cleanupCalls=0;
  const first=coordinator.start('sign-in',async()=>{throw new Error('secret-provider-detail');},
    async()=>{cleanupCalls+=1;});
  assert.deepEqual(await first.promise,{decision:'FAILED'});
  assert.equal(cleanupCalls,1);
  assert.equal(coordinator.start('register',async()=>{}).decision,'STARTED');
});

test('cleanup failure retains debt and denies restart until same flow cleans up', async()=>{
  const {coordinator}=pair();let attempts=0;
  const run=coordinator.start('sign-in',async()=>{},async()=>{
    attempts+=1;
    if (attempts===1) throw new Error('secret-cleanup-detail');
  });
  assert.deepEqual(await run.promise,{decision:'CLEANUP_PENDING'});
  assert.equal(coordinator.start('register',async()=>{}).decision,'BUSY');
  assert.deepEqual(await coordinator.retryCleanup(),{decision:'SETTLED_NO_AUTHORITY'});
  assert.equal(attempts,2);
  assert.equal(coordinator.start('register',async()=>{}).decision,'STARTED');
});

test('unobserved external switch denies a new mutation until observed',()=>{
  const a={uid:'a'};const b={uid:'b'};
  const {auth,coordinator}=pair(a);
  auth.currentUser=b;
  assert.equal(coordinator.start('sign-out',async()=>{}).decision,'UNOBSERVED_AUTH_CHANGE');
  coordinator.observeAuthChange(b);
  assert.equal(coordinator.start('sign-out',async()=>{}).decision,'STARTED');
});

test('cancellation during effect retains ownership and cleans after effect settles', async()=>{
  const {coordinator}=pair();let effects=0;let cleanups=0;let cleanupSafe;
  const blocker=deferred();
  const run=coordinator.start('mfa-enroll',async()=>{
    await blocker.promise;
    effects+=1;
  },async context=>{cleanups+=1;cleanupSafe=context.isStartUserCurrent();});
  assert.equal(run.cancel(),true);
  blocker.resolve();
  assert.equal((await run.promise).decision,'STALE');
  assert.equal(effects,1); // Already-started work is not cancellable.
  assert.equal(cleanups,1);
  assert.equal(cleanupSafe,false);
});
