import { createSmsBrowserCoordination } from './sms-browser-coordination.js';
import { createSmsPreparationCoordinator } from './sms-preparation-coordinator.js';
import { createSmsRequestRetryStore } from './sms-request-retry.js';

function deny() { throw new Error('SMS browser preparation composition dependencies are required.'); }

export function createSmsPreparationBrowserComposition({ storage, locks, digestHex, actorUid, now, createLeaseToken, createRequestId, prepare, classifyOutcome, coordination } = {}) {
  if (!storage || typeof storage.getItem !== 'function' || typeof storage.setItem !== 'function' || typeof storage.removeItem !== 'function'
    || typeof digestHex !== 'function' || typeof actorUid !== 'function'
    || typeof now !== 'function' || typeof createLeaseToken !== 'function' || typeof createRequestId !== 'function'
    || typeof prepare !== 'function' || typeof classifyOutcome !== 'function'
    || (coordination === undefined && (!locks || typeof locks.request !== 'function'))
    || (coordination !== undefined && (!coordination || typeof coordination.acquire !== 'function' || typeof coordination.release !== 'function'))) deny();
  const retryStore = createSmsRequestRetryStore({ storage, digestHex, actorUid, now });
  const browserCoordination = coordination ?? createSmsBrowserCoordination({ locks, digestHex, createLeaseToken });
  const coordinator = createSmsPreparationCoordinator({ retryStore, actorUid, prepare, classifyOutcome, coordination: browserCoordination, createRequestId });
  async function observe(intent) {
    let value;
    try { value = await retryStore.observe(intent); } catch { throw new Error('SMS browser observation unavailable.'); }
    if (value === null) return null;
    try {
      if (!value || typeof value !== 'object' || Array.isArray(value)
        || Object.keys(value).sort().join('|') !== 'createdAt|requestId|status|storageKey'
        || value.status !== 'pending' || typeof value.requestId !== 'string' || !/^[0-9a-f]{32}$/.test(value.requestId)
        || !Number.isSafeInteger(value.createdAt) || value.createdAt < 0 || typeof value.storageKey !== 'string') throw new Error('invalid');
      return Object.freeze({ status: value.status, requestId: value.requestId, createdAt: value.createdAt });
    } catch { throw new Error('SMS browser observation unavailable.'); }
  }
  return Object.freeze({
    prepare: coordinator.prepare,
    observe
  });
}
