// MEMORY PORTS ONLY. Actual current host policy; no native witness or durability.
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {loadDocumentHost, createDocumentServerFixture} from './package6-document-server-fixture.mjs';
import {buildDocumentInitiationSource} from '../../tools/package6-document-initiation-source.mjs';
import {prepareDocumentFlowRuntimePlan, documentFlowHash} from '../../tools/package6-document-flow-runtime-plan.mjs';
import {createDocumentFlowJournal} from '../../tools/package6-document-flow-runtime-journal.mjs';
import {createDocumentFlowIssuerScope} from '../../tools/package6-document-flow-runtime-issuer.mjs';
export function documentFlowRuntimeFixture({ioMode, loseSession = false} = {}) {
  const f = createDocumentServerFixture(), events = [], lines = [], versions = new Map(), journalWrites = [];
  const plan = prepareDocumentFlowRuntimePlan({owner: 'p6document-' + 'a'.repeat(32), sourceBucket: 'synthetic-source-bucket', scanBucket: 'synthetic-scan-bucket'});
  let journal, scope, allocated = false, commits = 0, sessions = 0, clock = Date.now();
  const Timestamp = f.options.Timestamp, stamp = () => Timestamp.fromMillis(++clock);
  const hash = value => documentFlowHash(JSON.stringify(value));
  const io = {openSync(path, flags, mode) {assert.equal(path, plan.journalFile); assert.equal(flags, 'wx'); assert.equal(mode, 0o600); events.push('open'); return 9;},
    writeSync(fd, bytes) {assert.equal(fd, 9); events.push('write'); journalWrites.push(bytes.toString()); return ioMode === 'short' ? bytes.length - 1 : bytes.length;},
    fsyncSync(fd) {assert.equal(fd, 9); events.push('fsync'); if (ioMode === 'fsync-failure') throw Error('MODEL_FSYNC_FAILURE'); lines.push(journalWrites.at(-1));},
    closeSync(fd) {assert.equal(fd, 9); events.push('close'); if (ioMode === 'close-failure') throw Error('MODEL_CLOSE_FAILURE');}};
  journal = createDocumentFlowJournal(plan, io); scope = createDocumentFlowIssuerScope({plan, journal, Timestamp});
  const capability = randomBytes(32).toString('base64url');
  const intake = {fixtureOwner: plan.owner, publicAccess: {tokenHash: documentFlowHash(capability), expiresAt: Timestamp.fromMillis(clock + 60000)}};
  const seedHash = hash(intake); scope.beginSeed(seedHash); assert.equal(f.rows.has(plan.intakePath), false);
  events.push('seed-dispatch'); f.rows.set(plan.intakePath, intake); const seedTime = stamp(); versions.set(plan.intakePath, seedTime);
  scope.seedCommitted({path: plan.intakePath, created: true, updateTime: seedTime, requestSha256: seedHash, responseSha256: hash({path: plan.intakePath, updateTime: seedTime})});
  const ref = path => ({path, id: path.split('/').at(-1)});
  const db = {projectId: plan.project, collection(name) {return {doc(id) {
    if (id === undefined) {assert.equal(name, 'publicIntakeUploadAuthorizations'); assert.equal(allocated, false); allocated = true; id = 'model-generated-grant-0001'; scope.allocateGrant(id);}
    return ref(name + '/' + id);
  }};}, async runTransaction(callback) {
    const writes = []; let writing = false;
    const result = await callback({get: async r => {assert.equal(writing, false); return {exists: f.rows.has(r.path), data: () => f.rows.get(r.path)};},
      create(r, data) {writing = true; assert.equal(f.rows.has(r.path),false); writes.push({kind: 'create', path: r.path, data});},
      update(r, data) {writing = true; writes.push({kind: 'update', path: r.path, data});}});
    if (!writes.length) {events.push('read-only-transaction'); return result;}
    // This foundation handles only the actual issuer's two-write first commit.
    // Later failure marking/finalization belong to the explicitly missing matrix.
    assert.equal(commits, 0); assert.equal(writes.length, 2);
    const [grant, update] = writes; assert.equal(grant.kind, 'create'); assert.equal(update.kind, 'update');
    assert.equal(update.path, plan.intakePath); const requestSha256 = hash(writes);
    scope.beginGrantCommit({grantAbsent: !f.rows.has(grant.path), requestSha256});
    // A future native adapter needs this create-if-absent precondition in its
    // independently witnessed request. The model does not qualify that adapter.
    assert.equal(f.rows.has(grant.path), false); events.push('grant-dispatch');
    const commitTime = stamp(); f.rows.set(grant.path, grant.data); f.rows.set(update.path, {...f.rows.get(update.path), ...update.data});
    versions.set(grant.path, commitTime); versions.set(update.path, commitTime); commits++;
    scope.grantCommitted({requestSha256, responseSha256: hash({paths: writes.map(w => w.path), commitTime}), grantCreated: true,
      grantUpdateTime: versions.get(grant.path), intakeUpdateTime: versions.get(update.path), commitTime}); return result;
  }};
  f.storage.bucket = bucket => ({name: bucket, file: path => ({async createResumableUpload(spec) {
    scope.beginSession({bucket, path, spec}); events.push('session-dispatch'); sessions++;
    const url = 'https://upload.example.invalid/secret-session-' + randomBytes(32).toString('hex');
    if (loseSession) {scope.fail(); throw Error('MODEL_SESSION_ACK_LOST');}
    scope.sessionReturned(url); return [url];
  }})});
  f.options.getFirestore = app => {assert.equal(app, f.options.app); return db;}; f.enable();
  const built = buildDocumentInitiationSource(); assert.equal(documentFlowHash(JSON.stringify(built)), plan.bundleSha256);
  const routes = loadDocumentHost(built)(f.options);
  return {plan, scope, journal, lines, events, rows: f.rows, versions, Timestamp, capability,
    counts: () => ({commits, sessions}),
    async issue() {
      const response = await routes.createPublicIntakeUploadV2({data: {intakeId: plan.intakeId, token: capability,
        folder: 'payrollIdUploads', name: plan.file.name, type: plan.file.label, contentType: plan.file.contentType, size: plan.file.size}});
      const grant = f.rows.get('publicIntakeUploadAuthorizations/' + response.authorizationId);
      return {response, grant, bound: scope.bindIssuedResponse(response, grant)};
    }};
}
