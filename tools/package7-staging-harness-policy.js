'use strict';

function authAdoptionDecision({ status = 0, errorCode = '', transportError = false, preflightAbsent = false,
  candidate, email, prefix, startedAt, now = Date.now() } = {}) {
  if (!preflightAbsent) throw new Error('Auth adoption requires an absent preflight');
  if (String(errorCode).toUpperCase().includes('EMAIL_EXISTS')) throw new Error('Auth collision must not be adopted');
  if (!transportError && !(Number(status) >= 500 && Number(status) <= 599)) throw new Error('Auth response is not ambiguous');
  const createdAt = Number(candidate?.createdAt);
  if (!candidate?.localId || candidate.email !== email || !email.startsWith(prefix.toLowerCase())
    || !email.endsWith('@example.invalid') || !Number.isFinite(createdAt)
    || createdAt < Number(startedAt) - 5000 || createdAt > Number(now) + 5000) {
    throw new Error('Ambiguous Auth create is not owned by this run');
  }
  return candidate.localId;
}

function requireAuthCleanupOwnership({ candidate, expected } = {}) {
  const createdAt = Number(candidate?.createdAt);
  if (!candidate?.localId || (expected?.uid && candidate.localId !== expected.uid) || candidate.email !== expected?.email
    || !candidate.email.startsWith(expected.prefix.toLowerCase()) || !candidate.email.endsWith('@example.invalid')
    || !Number.isFinite(createdAt) || createdAt < Number(expected.startedAt) - 5000
    || createdAt > Number(expected.createdByDeadline) + 5000) throw new Error('Auth cleanup ownership mismatch');
  return true;
}

async function resolveAmbiguousDocumentTarget({ lookup, adoption, removeTarget } = {}) {
  let candidate;
  try { candidate = await lookup(); } catch { return 'retain'; }
  if (!candidate) { removeTarget(); return 'absent'; }
  try { adoption(candidate); } catch (error) { removeTarget(); throw error; }
  return 'adopted';
}

async function resolveAmbiguousAuthTarget({ lookup, adoption, removeTarget, setUid } = {}) {
  let candidate;
  try { candidate = await lookup(); } catch { return 'retain'; }
  if (!candidate) { removeTarget(); return 'absent'; }
  try { setUid(adoption(candidate)); } catch (error) { removeTarget(); throw error; }
  return 'adopted';
}

async function resolveAuthCleanupCandidate({ entry, lookupByUid, lookupByEmail, ownership } = {}) {
  const candidate = entry.uid ? await lookupByUid(entry.uid) : await lookupByEmail(entry.email);
  if (!candidate) return null;
  ownership(candidate, entry);
  if (!entry.uid) entry.uid = candidate.localId;
  return candidate;
}

function removeExplicitCreateConflict({ kind, status = 0, errorCode = '', removeTarget } = {}) {
  const conflict = kind === 'document' ? [409, 412].includes(Number(status))
    : kind === 'auth' && String(errorCode).toUpperCase().includes('EMAIL_EXISTS');
  if (!conflict) return false;
  removeTarget();
  return true;
}

function requireExactBaselineCount(count, expected = 9) {
  if (!Number.isInteger(count) || count !== expected) throw new Error(`Staging user baseline mismatch (${count})`);
  return count;
}

async function runTwoPassCleanup({ sweep, wait, delayMs = 45000 } = {}) {
  const first = await sweep();
  const fatal = (first || []).filter(item => item?.fatal);
  await wait(delayMs);
  const second = await sweep();
  return [...fatal, ...(second || [])];
}

function documentAdoptionDecision({ status = 0, transportError = false, path, document, prefix, knownUids = [] } = {}) {
  if (!transportError && !(Number(status) >= 500 && Number(status) <= 599)) throw new Error('Document response is not ambiguous');
  const ownedUser = path.startsWith('users/') && document?.uid === path.split('/')[1]
    && String(document?.email || '').startsWith(prefix.toLowerCase()) && String(document?.email || '').endsWith('@example.invalid');
  const ownedOperation = path.startsWith('accountAdminOperations/') && document?.syntheticRunId === prefix
    && String(document?.reason || '').startsWith(prefix) && knownUids.includes(document?.actorUid) && knownUids.includes(document?.targetUid);
  if (!ownedUser && !ownedOperation) throw new Error('Ambiguous document create is not owned by this run');
  return true;
}

function refreshDecision({ status, originalToken, returnedToken = '' } = {}) {
  if (Number(status) === 400) return 'revoked';
  if (Number(status) !== 200) throw new Error('Unexpected refresh status');
  if (!returnedToken || returnedToken !== originalToken) throw new Error('Refresh token rotated; revocation result is inconclusive');
  return 'retry';
}

function boundedCallableFailure({ name, http, status, details = {} } = {}) {
  const allowedNames = new Set(['assignUserRoleV1', 'disableUserAccountV1', 'reenableUserAccountV1', 'getMyPendingAccountOperationV1']);
  const stages = new Set(['authorize', 'prepare', 'auth-update', 'token-revoke', 'finish', 'recovery']);
  const prepareSubstages = new Set(['prepare-existing-operation', 'prepare-target-auth',
    'prepare-transaction-read', 'prepare-policy', 'prepare-commit']);
  const stage = stages.has(String(details?.stage)) ? String(details.stage) : 'unreported';
  return {
    callable: allowedNames.has(String(name)) ? String(name) : 'unreported',
    http: Number.isInteger(Number(http)) ? Number(http) : 0,
    status: /^[A-Z_]{1,40}$/.test(String(status || '')) ? String(status) : 'APPLICATION_ERROR',
    stage,
    substage: stage === 'prepare' && prepareSubstages.has(String(details?.substage))
      ? String(details.substage) : 'unreported',
    correlationId: /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(String(details?.correlationId || ''))
      ? String(details.correlationId) : 'unreported'
  };
}

module.exports = { authAdoptionDecision, documentAdoptionDecision, refreshDecision, requireAuthCleanupOwnership,
  resolveAmbiguousDocumentTarget, resolveAmbiguousAuthTarget, resolveAuthCleanupCandidate, removeExplicitCreateConflict,
  runTwoPassCleanup, requireExactBaselineCount, boundedCallableFailure };
