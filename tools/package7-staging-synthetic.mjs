import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const workflow = require('../functions-account-admin/account-admin-workflow.js');
const harnessPolicy = require('./package7-staging-harness-policy.js');

const PROJECT = 'pal-safety-hub-staging';
const API_KEY = 'AIzaSyB0LPD5BRZugX3cRlJAk_GDhtH3r853G5Q';
const REGION = 'us-central1';
const CONFIRM = '--confirm-package7-staging-synthetic';
const COST_CONFIRM = '--confirm-package7-under-1-dollar';
const PREFIX = `PAL-SYNTHETIC-P7-STAGING-${crypto.randomBytes(6).toString('hex')}`;
const CALLABLES = Object.freeze(['assignUserRoleV1', 'disableUserAccountV1', 'reenableUserAccountV1', 'getMyPendingAccountOperationV1']);
if (!process.argv.includes(CONFIRM)) throw new Error(`Refusing execution without ${CONFIRM}`);
if (!process.argv.includes(COST_CONFIRM)) throw new Error(`Refusing execution without ${COST_CONFIRM}`);

const manifest = { runId: PREFIX, users: [], docs: [], attemptedUsers: [], attemptedDocs: [], retained: [], assertions: [] };
const humanToken = () => execFileSync('gcloud', ['auth', 'print-access-token'], { encoding: 'utf8' }).trim();
const AUTH_ADMIN_TOKEN = fs.readFileSync(0, 'utf8').trim();
if (!AUTH_ADMIN_TOKEN || AUTH_ADMIN_TOKEN.length > 4096 || /\s/.test(AUTH_ADMIN_TOKEN)) {
  throw new Error('Missing or malformed in-memory Auth Admin token');
}
const authAdminToken = () => AUTH_ADMIN_TOKEN;
const bounded = value => String(value || '').replace(/[\r\n]/g, ' ').slice(0, 160);
const EXPECTED_INVENTORY_SHA = '0b83104f8c2be9703fba0c67b50cf5770d0e78fa12c7137f14e2133d412c1864';
const EXPECTED_HOSTING_SHA = '458e83113123394d2a9eb5d31ff726c5807a7e2cf534dc2fe67ce244aa669c91';
const EXPECTED_BASELINE_USER_COUNT = 9;

async function preflightInfrastructure() {
  const staging = JSON.parse(execFileSync('firebase', ['functions:list', '--project', PROJECT, '--json'], { encoding: 'utf8' })).result || [];
  const normalized = staging.sort((a, b) => a.id.localeCompare(b.id))
    .map(item => `${item.id}|${item.region}|${item.runtime}|${item.state}|${item.codebase}|${item.hash}|${item.serviceAccount}`).join('\n');
  const inventorySha = crypto.createHash('sha256').update(normalized).digest('hex');
  if (staging.length !== 22 || inventorySha !== EXPECTED_INVENTORY_SHA) throw new Error('Staging Function inventory drift');
  const p7 = staging.filter(item => CALLABLES.includes(item.id));
  if (p7.length !== 4 || p7.some(item => item.state !== 'ACTIVE' || item.runtime !== 'nodejs22'
    || item.region !== 'us-central1' || item.codebase !== 'account-admin-v1'
    || item.hash !== '43c7400914a93c5e092054fb1e4b049968cccadd'
    || item.serviceAccount !== 'pal-staging-account-admin@pal-safety-hub-staging.iam.gserviceaccount.com')) {
    throw new Error('Package 7 Function preflight mismatch');
  }
  const production = JSON.parse(execFileSync('firebase', ['functions:list', '--project', 'pal-safety-hub', '--json'], { encoding: 'utf8' })).result || [];
  if (production.some(item => CALLABLES.includes(item.id))) throw new Error('Production unexpectedly contains Package 7 Functions');
  for (const domain of ['web.app', 'firebaseapp.com']) {
    const hosting = await fetch(`https://pal-safety-hub-staging.${domain}/index.html`).then(response => {
      if (!response.ok) throw new Error(`Staging Hosting preflight ${response.status}`);
      return response.arrayBuffer();
    });
    if (crypto.createHash('sha256').update(Buffer.from(hosting)).digest('hex') !== EXPECTED_HOSTING_SHA) throw new Error('Staging Hosting hash drift');
  }
}

function fsValue(value) {
  if (typeof value === 'string') return { stringValue: value };
  if (typeof value === 'boolean') return { booleanValue: value };
  if (Number.isInteger(value)) return { integerValue: String(value) };
  if (value && typeof value === 'object') return { mapValue: { fields: fsFields(value) } };
  throw new Error('Unsupported synthetic Firestore value');
}
const fsFields = object => Object.fromEntries(Object.entries(object).map(([key, value]) => [key, fsValue(value)]));
function fromValue(value = {}) {
  if ('stringValue' in value) return value.stringValue;
  if ('booleanValue' in value) return value.booleanValue;
  if ('integerValue' in value) return Number(value.integerValue);
  if ('timestampValue' in value) return value.timestampValue;
  if ('mapValue' in value) return fromFields(value.mapValue.fields || {});
  return undefined;
}
const fromFields = fields => Object.fromEntries(Object.entries(fields || {}).map(([key, value]) => [key, fromValue(value)]));

async function request(url, options = {}, expected = [200]) {
  const response = await fetch(url, options);
  const raw = await response.text();
  let body = {}; try { body = raw ? JSON.parse(raw) : {}; } catch {}
  if (!expected.includes(response.status)) throw new Error(`Bounded request failure ${response.status} at ${new URL(url).hostname}`);
  return { status: response.status, body };
}

async function countUsers() {
  const { body } = await request(`https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents:runAggregationQuery`, {
    method: 'POST', headers: { Authorization: `Bearer ${humanToken()}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ structuredAggregationQuery: { structuredQuery: { from: [{ collectionId: 'users' }] },
      aggregations: [{ alias: 'exact_count', count: {} }] } })
  });
  const rows = Array.isArray(body) ? body : [];
  const count = Number(rows[0]?.result?.aggregateFields?.exact_count?.integerValue);
  if (!Number.isInteger(count) || count < 0) throw new Error('User count aggregation was unavailable');
  return count;
}

async function createDoc(path, data) {
  if (await getDoc(path)) throw new Error('Create-only synthetic document preflight conflict');
  manifest.docs.push(path);
  manifest.attemptedDocs.push(path);
  let response; let transportError = false;
  try {
    response = await fetch(`https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents/${path}?currentDocument.exists=false`, {
      method: 'PATCH', headers: { Authorization: `Bearer ${humanToken()}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ fields: fsFields(data) })
    });
  } catch { transportError = true; }
  if (response?.ok) return;
  if (harnessPolicy.removeExplicitCreateConflict({ kind: 'document', status: response?.status,
    removeTarget: () => {
      manifest.docs = manifest.docs.filter(item => item !== path);
      manifest.attemptedDocs = manifest.attemptedDocs.filter(item => item !== path);
    } })) {
    throw new Error(`Create-only synthetic document conflict ${response.status}`);
  }
  let adopted;
  try {
    const decision = await harnessPolicy.resolveAmbiguousDocumentTarget({
      lookup: async () => getDoc(path),
      adoption: document => harnessPolicy.documentAdoptionDecision({ status: response?.status || 0, transportError,
        path, document, prefix: PREFIX, knownUids: manifest.users.map(user => user.uid).filter(Boolean) }),
      removeTarget: () => { manifest.docs = manifest.docs.filter(item => item !== path); }
    });
    if (decision === 'adopted') adopted = await getDoc(path);
    if (decision === 'absent') throw new Error(`Ambiguous document create proved absent ${response?.status || 0}`);
    if (decision === 'retain') throw new Error(`Ambiguous document create retained for cleanup ${response?.status || 0}`);
  } catch (error) {
    if (/^Ambiguous document create/.test(error.message)) throw error;
    throw new Error(`Ambiguous document create was not safely adoptable ${response?.status || 0}`);
  }
  if (/password|idtoken|refreshtoken|https?:\/\//i.test(JSON.stringify(adopted || {}))) throw new Error('Adopted document contained forbidden fields');
  throw new Error(`Ambiguous document create adopted for exact cleanup ${response?.status || 0}`);
}
async function getDoc(path) {
  const response = await fetch(`https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents/${path}`, { headers: { Authorization: `Bearer ${humanToken()}` } });
  if (response.status === 404) return null;
  if (!response.ok) throw new Error(`Exact document read failed ${response.status}`);
  return fromFields((await response.json()).fields || {});
}
async function deleteDoc(path) {
  const response = await fetch(`https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents/${path}`, { method: 'DELETE', headers: { Authorization: `Bearer ${humanToken()}` } });
  if (![200, 404].includes(response.status)) throw new Error(`Exact document deletion failed ${response.status}`);
}
async function patchOwnedProfile(user, data) {
  const current = await getDoc(`users/${user.uid}`);
  if (!current || current.uid !== user.uid || current.email !== user.email || !current.email.endsWith('@example.invalid')) {
    throw new Error('Synthetic profile ownership mismatch before patch');
  }
  const masks = Object.keys(data).map(key => `updateMask.fieldPaths=${encodeURIComponent(key)}`).join('&');
  await request(`https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents/users/${user.uid}?${masks}&currentDocument.exists=true`, {
    method: 'PATCH', headers: { Authorization: `Bearer ${humanToken()}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ fields: fsFields(data) })
  });
}

async function createUser(kind, role, { verified = true, disabled = false, legacy = false } = {}) {
  const email = `${PREFIX.toLowerCase()}-${kind}@example.invalid`;
  const password = `P7!${crypto.randomBytes(20).toString('base64url')}aZ9`;
  const before = Date.now();
  const preexisting = await lookupUserByEmail(email);
  if (preexisting) throw new Error('Synthetic Auth email preflight conflict');
  const user = { kind, uid: '', email, password, idToken: '', refreshToken: '', startedAt: before, createdByDeadline: before + 60000 };
  manifest.users.push(user);
  manifest.attemptedUsers.push(user);
  let response; let transportError = false;
  try {
    response = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=${API_KEY}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, password, returnSecureToken: true })
    });
  } catch { transportError = true; }
  const signedUp = response ? await response.json().catch(() => ({})) : {};
  if (response?.ok) {
    user.uid = signedUp.localId; user.idToken = signedUp.idToken; user.refreshToken = signedUp.refreshToken;
  } else {
    if (!transportError && harnessPolicy.removeExplicitCreateConflict({ kind: 'auth',
      errorCode: signedUp?.error?.message, removeTarget: () => {
        manifest.users = manifest.users.filter(item => item !== user);
        manifest.attemptedUsers = manifest.attemptedUsers.filter(item => item !== user);
      } })) {
      throw new Error('Synthetic Auth collision was not adopted');
    }
    try {
      const decision = await harnessPolicy.resolveAmbiguousAuthTarget({
        lookup: async () => lookupUserByEmail(email),
        adoption: candidate => harnessPolicy.authAdoptionDecision({ status: response?.status || 0,
          errorCode: signedUp?.error?.message, transportError, preflightAbsent: true, candidate, email,
          prefix: PREFIX, startedAt: before }),
        removeTarget: () => { manifest.users = manifest.users.filter(item => item !== user); },
        setUid: uid => { user.uid = uid; }
      });
      if (decision === 'absent') throw new Error(`Ambiguous Auth create proved absent ${response?.status || 0}`);
      if (decision === 'retain') throw new Error(`Ambiguous Auth create retained for cleanup ${response?.status || 0}`);
    } catch (error) {
      if (/^Ambiguous Auth create/.test(error.message)) throw error;
      throw new Error(`Ambiguous Auth create was not safely adoptable ${response?.status || 0}`);
    }
    throw new Error(`Ambiguous Auth create adopted for exact cleanup ${response?.status || 0}`);
  }
  user.createdByDeadline = Date.now();
  await request(`https://identitytoolkit.googleapis.com/v1/projects/${PROJECT}/accounts:update`, {
    method: 'POST', headers: { Authorization: `Bearer ${authAdminToken()}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ localId: user.uid, emailVerified: verified, disableUser: false })
  });
  if (verified) {
    const { body: signedIn } = await request(`https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${API_KEY}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, password, returnSecureToken: true })
    });
    user.idToken = signedIn.idToken; user.refreshToken = signedIn.refreshToken;
  }
  if (disabled) await request(`https://identitytoolkit.googleapis.com/v1/projects/${PROJECT}/accounts:update`, {
    method: 'POST', headers: { Authorization: `Bearer ${authAdminToken()}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ localId: user.uid, disableUser: true })
  });
  const isAdmin = role === 'admin';
  const profile = { uid: user.uid, email, name: `${PREFIX} ${kind}`, role, accessLevel: role,
    admin: isAdmin, isAdmin, disabled, accountState: disabled ? 'disabled' : 'active' };
  if (!legacy) profile.registrationProvenance = 'trusted-synthetic-harness-v1';
  await createDoc(`users/${user.uid}`, profile);
  return user;
}

async function lookupUserByEmail(email) {
  const { body } = await request(`https://identitytoolkit.googleapis.com/v1/projects/${PROJECT}/accounts:lookup`, {
    method: 'POST', headers: { Authorization: `Bearer ${authAdminToken()}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: [email] })
  });
  const matches = (body.users || []).filter(user => String(user.email || '').toLowerCase() === email);
  if (matches.length > 1) throw new Error('Exact Auth email lookup was ambiguous');
  return matches[0] || null;
}

async function deleteUser(user) {
  const candidate = await harnessPolicy.resolveAuthCleanupCandidate({ entry: user,
    lookupByUid: lookupUserByUid, lookupByEmail: lookupUserByEmail,
    ownership: (found, expected) => harnessPolicy.requireAuthCleanupOwnership({ candidate: found,
      expected: { uid: expected.uid, email: expected.email, prefix: PREFIX, startedAt: expected.startedAt,
        createdByDeadline: expected.createdByDeadline } }) });
  if (!candidate) return;
  const response = await fetch(`https://identitytoolkit.googleapis.com/v1/projects/${PROJECT}/accounts:delete`, {
    method: 'POST', headers: { Authorization: `Bearer ${authAdminToken()}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ localId: user.uid })
  });
  if (response.status !== 200) throw new Error(`Exact Auth deletion failed ${response.status}`);
}
async function lookupUserByUid(uid) {
  const { body } = await request(`https://identitytoolkit.googleapis.com/v1/projects/${PROJECT}/accounts:lookup`, {
    method: 'POST', headers: { Authorization: `Bearer ${authAdminToken()}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ localId: [uid] })
  });
  return (body.users || []).find(user => user.localId === uid) || null;
}
async function assertUserAbsent(user) {
  const candidate = user.uid ? await lookupUserByUid(user.uid) : await lookupUserByEmail(user.email);
  if (candidate) throw new Error('Exact synthetic Auth user remains');
}

class CallableError extends Error {
  constructor(name, http, status, details = {}) {
    const safe = harnessPolicy.boundedCallableFailure({ name, http, status, details });
    super(`Callable ${safe.callable}/${safe.stage}/${safe.substage}/${safe.http}/${safe.status}/${safe.correlationId}`);
    this.name = 'CallableError'; Object.assign(this, safe);
  }
}
async function call(name, data, idToken = '') {
  if (!CALLABLES.includes(name)) throw new Error('Unapproved callable');
  const response = await fetch(`https://${REGION}-${PROJECT}.cloudfunctions.net/${name}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', ...(idToken ? { Authorization: `Bearer ${idToken}` } : {}) },
    body: JSON.stringify({ data })
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok || body.error) {
    throw new CallableError(name, response.status, body?.error?.status || 'APPLICATION_ERROR', body?.error?.details);
  }
  return body.result;
}
async function expectDenied(label, http, status, fn) {
  try { await fn(); } catch (error) {
    if (!(error instanceof CallableError) || error.http !== http || error.status !== status) throw error;
    manifest.assertions.push(`${label}:${http}/${status}`); return;
  }
  throw new Error(`${label} unexpectedly succeeded`);
}
const key = label => `${PREFIX.replace(/[^A-Za-z0-9_-]/g, '_')}_${label}_${crypto.randomBytes(5).toString('hex')}`;
async function action(name, target, actor, reason, nextRole = '', idempotencyKey = key(name)) {
  const result = await call(name, { targetUid: target.uid, reason: `${PREFIX} ${reason}`, nextRole, idempotencyKey }, actor.idToken);
  const operationId = crypto.createHash('sha256').update(`${actor.uid}:${idempotencyKey}`).digest('hex');
  const retained = [`accountAdminOperations/${operationId}`, `accountAdminAudit/${operationId}`];
  for (const path of retained) if (!manifest.retained.includes(path)) manifest.retained.push(path);
  return result;
}

async function validateRetainedAudit() {
  for (const path of manifest.retained) {
    const record = await getDoc(path);
    if (!record) throw new Error(`Expected immutable evidence missing: ${path}`);
    const serialized = JSON.stringify(record);
    if (/password|idtoken|refreshtoken|granttoken|https?:\/\//i.test(serialized)) throw new Error(`Secret-bearing retained evidence: ${path}`);
    if (path.startsWith('accountAdminAudit/')) {
      if (!/^[a-z0-9]{1,2}\*\*\*@example\.invalid$/.test(String(record.targetEmailMasked || ''))) throw new Error('Audit masking mismatch');
      if (!String(record.reason || '').startsWith(PREFIX)) throw new Error('Audit synthetic reason mismatch');
    }
  }
}

async function browserWriteDenied(user) {
  const response = await fetch(`https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents/users/${user.uid}?updateMask.fieldPaths=role`, {
    method: 'PATCH', headers: { Authorization: `Bearer ${user.idToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ fields: { role: { stringValue: 'admin' } } })
  });
  if (response.status !== 403) throw new Error(`Browser security write was not denied (${response.status})`);
  manifest.assertions.push('browser-security-write:403');
}
async function browserCollectionWriteDenied(user, collection) {
  const id = `${PREFIX}-${collection}`.replace(/[^A-Za-z0-9_-]/g, '_');
  const path = `${collection}/${id}`;
  if (await getDoc(path)) throw new Error(`Browser denial preflight conflict: ${collection}`);
  manifest.docs.push(path);
  const response = await fetch(`https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents/${path}`, {
    method: 'PATCH', headers: { Authorization: `Bearer ${user.idToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ fields: fsFields({ syntheticRunId: PREFIX, uid: user.uid, status: 'unauthorized-write-probe' }) })
  });
  if (response.status !== 403) throw new Error(`${collection} browser write was not denied (${response.status})`);
  manifest.assertions.push(`${collection}-browser-write:403`);
}
async function assertRefreshDenied(user) {
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    const response = await fetch(`https://securetoken.googleapis.com/v1/token?key=${API_KEY}`, {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: user.refreshToken })
    });
    if (response.status === 400) { manifest.assertions.push('revoked-refresh-token:400'); return; }
    const body = response.status === 200 ? await response.json().catch(() => ({})) : {};
    const decision = harnessPolicy.refreshDecision({ status: response.status, originalToken: user.refreshToken,
      returnedToken: String(body.refresh_token || '') });
    if (decision !== 'retry') throw new Error('Unexpected refresh decision');
    await new Promise(resolve => setTimeout(resolve, 2000));
  }
  throw new Error('Revoked refresh token remained accepted past bounded deadline');
}
async function assertSignInDenied(user) {
  const response = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${API_KEY}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: user.email, password: user.password, returnSecureToken: true })
  });
  if (response.status !== 400) throw new Error(`Disabled account sign-in was not denied (${response.status})`);
  manifest.assertions.push('disabled-new-token:400');
}
async function refreshSignIn(user) {
  const { body } = await request(`https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${API_KEY}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: user.email, password: user.password, returnSecureToken: true })
  });
  user.idToken = body.idToken; user.refreshToken = body.refreshToken;
}

async function seedAndRecover(admin1, admin2, target) {
  const reason = `${PREFIX} seeded recovery evidence`;
  const idempotencyKey = key('seeded_recovery');
  const normalized = workflow.normalizeRequest({ action: 'assign-role', targetUid: target.uid, nextRole: 'foreman', reason, idempotencyKey });
  const operationId = crypto.createHash('sha256').update(`${admin1.uid}:${idempotencyKey}`).digest('hex');
  const lock = { operationId, version: 1 };
  const oldProfile = await getDoc(`users/${target.uid}`);
  const pendingUpdate = workflow.pendingProfileUpdate('assign-role', lock, 'employee');
  const pendingSnapshot = workflow.profileSecuritySnapshot({ ...oldProfile, ...pendingUpdate });
  await patchOwnedProfile(target, { ...pendingUpdate, accountAdminVersion: 1 });
  await createDoc(`accountAdminOperations/${operationId}`, {
    syntheticRunId: PREFIX,
    actorUid: admin1.uid, targetUid: target.uid, action: 'assign-role', reason, idempotencyKey,
    requestFingerprint: workflow.requestFingerprint(admin1.uid, normalized), policyVersion: workflow.POLICY_VERSION,
    operationVersion: 1, status: 'pending', oldRole: 'employee', newRole: 'foreman', oldState: 'active',
    pendingSnapshot, revokeRequired: true
  });
  manifest.docs = manifest.docs.filter(path => path !== `accountAdminOperations/${operationId}`);
  manifest.attemptedDocs = manifest.attemptedDocs.filter(path => path !== `accountAdminOperations/${operationId}`);
  manifest.retained.push(`accountAdminOperations/${operationId}`, `accountAdminAudit/${operationId}`, `accountAdminRecoveryAudit/${operationId}`);
  await expectDenied('different-key-lock-conflict', 503, 'UNAVAILABLE', () =>
    action('assignUserRoleV1', target, admin1, 'different key must not take lock', 'office', key('conflict')));
  await pendingProfileAccessDenied(target);
  const recovered = await call('getMyPendingAccountOperationV1', { targetUid: target.uid }, admin1.idToken);
  if (recovered?.idempotencyKey !== idempotencyKey || recovered?.targetUid !== target.uid || recovered?.nextRole !== 'foreman') {
    throw new Error('Original Admin recovery response mismatch');
  }
  await expectDenied('recovery-takeover', 400, 'FAILED_PRECONDITION', () => call('getMyPendingAccountOperationV1', { targetUid: target.uid }, admin2.idToken));
  await action('assignUserRoleV1', target, admin1, 'seeded recovery evidence', 'foreman', idempotencyKey);
  const finalProfile = await getDoc(`users/${target.uid}`);
  if (finalProfile?.role !== 'foreman' || finalProfile?.accountState !== 'active' || finalProfile?.accountAdminLock) {
    throw new Error('Seeded recovery did not atomically finish');
  }
  manifest.assertions.push('seeded-recovery-original-actor:passed', 'seeded-recovery-no-takeover:passed');
}

async function pendingProfileAccessDenied(user) {
  const url = `https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents/users/${user.uid}`;
  const read = await fetch(url, { headers: { Authorization: `Bearer ${user.idToken}` } });
  if (read.status !== 403) throw new Error(`Pending profile read was not denied (${read.status})`);
  const write = await fetch(`${url}?updateMask.fieldPaths=name`, {
    method: 'PATCH', headers: { Authorization: `Bearer ${user.idToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ fields: { name: { stringValue: `${PREFIX} pending write probe` } } })
  });
  if (write.status !== 403) throw new Error(`Pending profile write was not denied (${write.status})`);
  manifest.assertions.push('seeded-pending-profile-read-write:403');
}

async function cleanup() {
  const docTargets = [...new Set([...manifest.docs, ...manifest.attemptedDocs])].filter(path => !manifest.retained.includes(path));
  const userTargets = [...new Set([...manifest.users, ...manifest.attemptedUsers])];
  const sweep = async () => {
    const failures = [];
    for (const path of [...docTargets].reverse()) {
      try {
        const existing = await getDoc(path);
        if (!existing) continue;
        const owned = path.startsWith('users/')
          ? existing.uid === path.split('/')[1] && String(existing.email || '').startsWith(PREFIX.toLowerCase())
          : existing.syntheticRunId === PREFIX;
        if (!owned) { failures.push({ fatal: true, message: `Cleanup ownership mismatch:${path}` }); continue; }
        await deleteDoc(path);
      } catch (error) { failures.push({ fatal: false, message: bounded(error.message) }); }
    }
    for (const user of [...userTargets].reverse()) {
      try { await deleteUser(user); } catch (error) {
        failures.push({ fatal: /ownership mismatch/i.test(error.message), message: bounded(error.message) });
      }
    }
    for (const path of docTargets) {
      if (await getDoc(path).catch(() => ({ inventoryFailure: true }))) failures.push({ fatal: false, message: `document remains or unreadable:${path}` });
    }
    for (const user of userTargets) {
      await assertUserAbsent(user).catch(error => failures.push({ fatal: false, message: bounded(error.message) }));
    }
    return failures;
  };
  const failureRecords = await harnessPolicy.runTwoPassCleanup({ sweep,
    wait: delay => new Promise(resolve => setTimeout(resolve, delay)), delayMs: 45000 });
  const failures = failureRecords.map(item => item.message);
  const finalCount = await countUsers().catch(() => -1);
  try { harnessPolicy.requireExactBaselineCount(finalCount, EXPECTED_BASELINE_USER_COUNT); }
  catch { failures.push(`final user baseline mismatch ${finalCount}`); }
  for (const user of userTargets) { user.password = ''; user.idToken = ''; user.refreshToken = ''; }
  if (failures.length) throw new Error(`Cleanup failed: ${failures.join('; ').slice(0, 700)}`);
}

async function main() {
  await preflightInfrastructure();
  const initialCount = await countUsers();
  harnessPolicy.requireExactBaselineCount(initialCount, EXPECTED_BASELINE_USER_COUNT);
  try {
    const admin1 = await createUser('admin-one', 'admin');
    const admin2 = await createUser('admin-two', 'admin');
    const employee = await createUser('employee-target', 'employee');
    const unverifiedAdmin = await createUser('unverified-admin', 'admin', { verified: false });
    const unverifiedEmployee = await createUser('unverified-employee', 'employee', { verified: false });
    const disabledAdmin = await createUser('disabled-admin', 'admin', { disabled: true });
    const disabledEmployee = await createUser('disabled-employee', 'employee', { disabled: true });
    const legacyForeman = await createUser('legacy-foreman', 'foreman', { legacy: true });
    const recoveryTarget = await createUser('recovery-target', 'employee');

    await expectDenied('anonymous', 401, 'UNAUTHENTICATED', () => call('assignUserRoleV1', {}));
    await expectDenied('non-admin', 403, 'PERMISSION_DENIED', () => action('assignUserRoleV1', employee, legacyForeman, 'non admin denial', 'foreman'));
    await expectDenied('unverified-admin', 400, 'FAILED_PRECONDITION', () => action('assignUserRoleV1', employee, unverifiedAdmin, 'unverified denial', 'foreman'));
    await expectDenied('disabled-admin', 403, 'PERMISSION_DENIED', () => action('assignUserRoleV1', employee, disabledAdmin, 'disabled denial', 'foreman'));
    await expectDenied('unverified-target', 400, 'FAILED_PRECONDITION', () => action('assignUserRoleV1', unverifiedEmployee, admin1, 'unverified target denial', 'foreman'));
    await expectDenied('disabled-target', 400, 'FAILED_PRECONDITION', () => action('assignUserRoleV1', disabledEmployee, admin1, 'disabled target denial', 'foreman'));
    await expectDenied('second-admin-self-change', 400, 'FAILED_PRECONDITION', () => action('assignUserRoleV1', admin2, admin2, 'self change denial', 'employee'));
    await browserWriteDenied(employee);
    for (const collection of ['accountAdminOperations', 'accountAdminAudit', 'accountAdminRecoveryAudit', 'userAccessGrants']) {
      await browserCollectionWriteDenied(employee, collection);
    }

    const promoteKey = key('promote');
    await action('assignUserRoleV1', employee, admin1, 'promote synthetic employee', 'foreman', promoteKey);
    await action('assignUserRoleV1', employee, admin1, 'promote synthetic employee', 'foreman', promoteKey);
    await action('assignUserRoleV1', employee, admin1, 'reduce synthetic employee', 'employee');
    await action('disableUserAccountV1', employee, admin1, 'disable synthetic employee');
    await expectDenied('disabled-profile-live-check', 403, 'PERMISSION_DENIED', () => call('getMyPendingAccountOperationV1', { targetUid: admin1.uid }, employee.idToken));
    await assertRefreshDenied(employee);
    await assertSignInDenied(employee);
    await expectDenied('disabled-target-admin-action', 400, 'FAILED_PRECONDITION', () => action('assignUserRoleV1', employee, admin1, 'blocked while disabled', 'foreman'));
    await action('reenableUserAccountV1', employee, admin1, 're-enable safely as employee', 'employee');
    await refreshSignIn(employee);
    await seedAndRecover(admin1, admin2, recoveryTarget);

    const profile = await getDoc(`users/${employee.uid}`);
    if (profile?.role !== 'employee' || profile?.accountState !== 'active' || profile?.disabled !== false || profile?.accountAdminLock) {
      throw new Error('Final Employee state mismatch');
    }
    if (!(await getDoc(`users/${legacyForeman.uid}`))) throw new Error('Legacy verified profile compatibility failed');
    await validateRetainedAudit();
    manifest.assertions.push('role-disable-reenable:passed', 'same-key-idempotency:passed', 'legacy-profile:passed');
    console.log(JSON.stringify({ status: 'PASS', runId: PREFIX, assertions: manifest.assertions, retained: manifest.retained }));
  } finally {
    await cleanup();
  }
}

main().catch(error => { console.error(JSON.stringify({ status: 'FAIL', stage: bounded(error.message) })); process.exitCode = 1; });
