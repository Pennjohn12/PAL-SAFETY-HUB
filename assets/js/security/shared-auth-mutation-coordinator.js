'use strict';

// Unimported local contract. Every mutation of one Auth instance must use its
// one coordinator; every Auth observer event must be fed to observeAuthChange.
// Neither a UI timeout nor cancellation can cancel an already-started SDK call.
const instances = new WeakMap();
const KINDS = new Set(['sign-in','register','sign-out','mfa-sign-in','mfa-enroll','reauth']);

function createSharedAuthMutationCoordinator(auth) {
  if (!auth || typeof auth !== 'object' || !('currentUser' in auth))
    throw new TypeError('Auth instance required');
  if (instances.has(auth)) return instances.get(auth);

  let generation = 0;
  let lastObservedUser = auth.currentUser;
  let active = null;
  let nextFlowId = 1;
  const issuedSnapshots = new WeakSet();

  function observeAuthChange(user) {
    if (user !== null && (!user || typeof user !== 'object'))
      throw new TypeError('Auth user required');
    // Even an already-stale callback invalidates work based on the earlier state.
    generation += 1;
    lastObservedUser = user;
    return user === auth.currentUser;
  }

  function snapshot() {
    if (active || lastObservedUser !== auth.currentUser) return null;
    const value = Object.freeze({generation,user:auth.currentUser});
    issuedSnapshots.add(value);
    return value;
  }

  function isCurrent(value) {
    return !!value && typeof value === 'object' && issuedSnapshots.has(value)
      && !active && generation === value.generation
      && auth.currentUser === value.user && lastObservedUser === value.user;
  }

  function cleanupContext(flow) {
    return Object.freeze({flowId:flow.id,kind:flow.kind,startUser:flow.startUser,
      canceled:flow.canceled,
      isStartUserCurrent:() => active === flow && !flow.canceled
        && generation === flow.generation && auth.currentUser === flow.startUser
        && lastObservedUser === flow.startUser});
  }

  async function finishCleanup(flow) {
    try {
      await flow.cleanup(cleanupContext(flow));
    } catch {
      flow.cleanupDebt = true;
      return Object.freeze({decision:'CLEANUP_PENDING'});
    }
    flow.cleanupDebt = false;
    if (active === flow) active = null;
    const stale = flow.canceled || generation !== flow.generation
      || lastObservedUser !== auth.currentUser;
    return Object.freeze({decision:flow.failed ? 'FAILED' : stale ? 'STALE' : 'SETTLED_NO_AUTHORITY'});
  }

  function start(kind,effect,cleanup=async()=>{}) {
    if (!KINDS.has(kind) || typeof effect !== 'function' || typeof cleanup !== 'function')
      throw new TypeError('Mutation contract required');
    if (active) return Object.freeze({decision:'BUSY'});
    if (lastObservedUser !== auth.currentUser)
      return Object.freeze({decision:'UNOBSERVED_AUTH_CHANGE'});
    generation += 1;
    const flow = {id:nextFlowId++,kind,startUser:auth.currentUser,
      generation,canceled:false,settled:false,failed:false,cleanupDebt:false,cleanup};
    active = flow;
    const context = Object.freeze({flowId:flow.id,kind,startUser:flow.startUser,
      isOwned:() => active === flow && !flow.canceled && generation === flow.generation
        && auth.currentUser === flow.startUser && lastObservedUser === flow.startUser});
    const promise = (async()=>{
      try {
        if (!flow.canceled) await effect(context);
      } catch { flow.failed = true; }
      flow.settled = true;
      return finishCleanup(flow);
    })();
    return Object.freeze({decision:'STARTED',flowId:flow.id,promise,
      cancel:() => {
        if (active !== flow || flow.canceled) return false;
        flow.canceled = true;
        generation += 1;
        return true;
      }});
  }

  async function retryCleanup() {
    const flow=active;
    if (!flow || !flow.settled || !flow.cleanupDebt || flow.retrying)
      return Object.freeze({decision:'NO_CLEANUP_DEBT'});
    flow.retrying = true;
    try { return await finishCleanup(flow); }
    finally { flow.retrying = false; }
  }

  const coordinator = Object.freeze({observeAuthChange,snapshot,isCurrent,start,retryCleanup});
  instances.set(auth,coordinator);
  return coordinator;
}

module.exports={createSharedAuthMutationCoordinator};
