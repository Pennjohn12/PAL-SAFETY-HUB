import test from 'node:test';
import assert from 'node:assert/strict';
import {documentFlowRuntimeFixture} from './helpers/package6-document-flow-runtime-fixture.mjs';
import {prepareDocumentFlowRuntimePlan, documentFlowHash} from '../tools/package6-document-flow-runtime-plan.mjs';
import {createDocumentFlowJournal} from '../tools/package6-document-flow-runtime-journal.mjs';
import {createDocumentFlowIssuerScope} from '../tools/package6-document-flow-runtime-issuer.mjs';
const digest = 'a'.repeat(64);
function journalHarness({construct = true} = {}) {
  const plan = prepareDocumentFlowRuntimePlan({owner: 'p6document-' + 'b'.repeat(32), sourceBucket: 'synthetic-left-bucket', scanBucket: 'synthetic-right-bucket'});
  const rows = [], io = {openSync: () => 3, writeSync: (fd, b) => {rows.push(b.toString()); return b.length;}, fsyncSync: () => {}, closeSync: () => {}};
  return {plan, io, rows, journal: construct ? createDocumentFlowJournal(plan, io) : null};
}
class Stamp {constructor(seconds, nanoseconds) {this.seconds = seconds; this.nanoseconds = nanoseconds;}}
function seededScope() {
  const f = journalHarness(), scope = createDocumentFlowIssuerScope({plan: f.plan, journal: f.journal, Timestamp: Stamp});
  scope.beginSeed(digest); scope.seedCommitted({path: f.plan.intakePath, created: true, updateTime: new Stamp(1, 0), requestSha256: digest, responseSha256: digest});
  return {...f, scope};
}
test('actual current issuer creates its grant after journal fsync, binds the real session response and never logs secrets', async () => {
  const f = documentFlowRuntimeFixture();
  assert.equal([...f.rows.keys()].filter(path => path.startsWith('publicIntakeUploadAuthorizations/')).length, 0, 'grant is not a seed');
  const {response, grant, bound} = await f.issue();
  assert.equal(bound.authorizationId, response.authorizationId); assert.equal(grant.state, 'issued');
  assert.equal(grant.path, bound.sourcePath); assert.deepEqual(f.counts(), {commits: 1, sessions: 1});
  for (const event of ['seed-dispatch', 'grant-dispatch', 'session-dispatch']) assert.equal(f.events[f.events.indexOf(event) - 1], 'fsync');
  const text = f.lines.join(''); for (const secret of [f.capability, response.grantToken, response.uploadUrl]) assert.equal(text.includes(secret), false);
  assert.equal(f.lines.length, 7); assert.equal(f.scope.diagnostic().phase, 'ISSUED');
  assert.equal(f.scope.diagnostic().versions.length, 2); assert.equal(bound.ownershipCredit, false); assert.equal(bound.executionReady, false);
  assert.equal(f.rows.has('newHireIntakes/intake-1'), true, 'unrelated modeled record preserved');
  assert.equal(typeof f.scope.cleanup, 'undefined'); f.journal.close(); assert.equal(f.journal.diagnostic().closed, true);
});
test('journal short writes or failed fsync deny before any modeled issuer dispatch', () => {
  assert.throws(() => documentFlowRuntimeFixture({ioMode: 'short'}));
  assert.throws(() => documentFlowRuntimeFixture({ioMode: 'fsync-failure'}));
});
test('lost session acknowledgement preserves the created grant but cannot publish ownership or retry', async () => {
  const f = documentFlowRuntimeFixture({loseSession: true}); await assert.rejects(f.issue());
  assert.deepEqual(f.counts(), {commits: 1, sessions: 1}); assert.equal(f.scope.diagnostic().unsafe, true);
  assert.equal([...f.rows.keys()].filter(path => path.startsWith('publicIntakeUploadAuthorizations/')).length, 1);
  assert.equal(f.journal.diagnostic().pending, 1); assert.throws(() => f.journal.close());
  assert.throws(() => f.scope.allocateGrant('another-grant')); assert.equal(f.scope.diagnostic().cleanupReady, false);
});
test('mismatched or zero-write seed receipt cannot create ownership', () => {
  for (const changes of [{created: false}, {requestSha256: 'b'.repeat(64)}, {updateTime: {seconds: 1, nanoseconds: 0}}]) {
    const f = journalHarness(), scope = createDocumentFlowIssuerScope({plan: f.plan, journal: f.journal, Timestamp: Stamp}); scope.beginSeed(digest);
    assert.throws(() => scope.seedCommitted({path: f.plan.intakePath, created: true, updateTime: new Stamp(1, 0), requestSha256: digest, responseSha256: digest, ...changes}));
    assert.equal(scope.diagnostic().versions.length, 0); assert.equal(scope.diagnostic().unsafe, true);
  }
});
test('existing grant, duplicate allocation and stale commit versions fail closed', () => {
  {const f = seededScope(); f.scope.allocateGrant('grant-1'); assert.throws(() => f.scope.beginGrantCommit({grantAbsent: false, requestSha256: digest}));}
  {const f = seededScope(); f.scope.allocateGrant('grant-1'); assert.throws(() => f.scope.allocateGrant('grant-2'));}
  for (const changes of [{requestSha256: 'b'.repeat(64)}, {grantCreated: false}, {intakeUpdateTime: new Stamp(1, 0)}, {grantUpdateTime: new Stamp(3, 0)}, {grantUpdateTime: new Stamp(0, 999999999)}]) {
    const f = seededScope(); f.scope.allocateGrant('grant-1'); f.scope.beginGrantCommit({grantAbsent: true, requestSha256: digest});
    assert.throws(() => f.scope.grantCommitted({requestSha256: digest, responseSha256: digest, grantCreated: true,
      grantUpdateTime: new Stamp(2, 0), intakeUpdateTime: new Stamp(2, 0), commitTime: new Stamp(2, 0), ...changes}));
    assert.equal(f.scope.diagnostic().versions.length, 1);
  }
});
test('late duplicate journal replies and unknown paths cannot widen the bounded journal', () => {
  const f = journalHarness(), token = f.journal.before({kind: 'INTAKE_CREATE', paths: [f.plan.intakePath], requestSha256: digest});
  f.journal.after(token, digest); assert.throws(() => f.journal.after(token, digest)); assert.equal(f.journal.diagnostic().unsafe, true);
  const g = journalHarness(); assert.throws(() => g.journal.before({kind: 'INTAKE_CREATE', paths: ['users/unrelated'], requestSha256: digest}));
  const h = journalHarness(); assert.throws(() => h.journal.before({kind: 'ISSUER_SESSION', paths: ['quarantine/newHireIntakes/' + h.plan.intakeId + '/payrollIdUploads/nested/grant.pdf'], requestSha256: digest}));
  assert.throws(() => prepareDocumentFlowRuntimePlan({owner: f.plan.owner + '\n', sourceBucket: f.plan.sourceBucket, scanBucket: f.plan.scanBucket}));
});
test('journal reentry remains failure and captured IO ports cannot be replaced', () => {
  const f = journalHarness(); f.io.writeSync = () => {throw Error('ports are captured once');};
  const token = f.journal.before({kind: 'INTAKE_CREATE', paths: [f.plan.intakePath], requestSha256: digest}); f.journal.after(token, digest);
  assert.equal(f.journal.diagnostic().unsafe, false, 'later replacement does not replace captured port');
  const g = journalHarness({construct: false}); let journal;
  const io = {...g.io, writeSync: (fd, bytes) => {if (journal) {try {journal.before({kind: 'INTAKE_CREATE', paths: [g.plan.intakePath], requestSha256: digest});} catch {}} return bytes.length;}};
  journal = createDocumentFlowJournal(g.plan, io);
  assert.throws(() => journal.before({kind: 'INTAKE_CREATE', paths: [g.plan.intakePath], requestSha256: digest}));
  assert.equal(journal.diagnostic().unsafe, true);
});
test('primary operation and journal closure failures stay separate', async () => {
  const f = documentFlowRuntimeFixture({loseSession: true, ioMode: 'close-failure'}); await assert.rejects(f.issue());
  const primary = f.scope.diagnostic().primaryPhase; assert.equal(primary, 'SESSION_PENDING'); assert.throws(() => f.scope.close());
  assert.equal(f.scope.diagnostic().primaryPhase, primary); assert.deepEqual(f.scope.diagnostic().closureFailures, ['JOURNAL_CLOSE']);
  assert.equal(f.scope.diagnostic().cleanupReady, false);
});
test('malformed descriptors do not run accessors or permit later admission', () => {
  const f = seededScope(); let reads = 0;
  f.scope.allocateGrant('grant-1'); const request = {requestSha256: digest}; Object.defineProperty(request, 'grantAbsent', {enumerable: true, get() {reads++; return true;}});
  assert.throws(() => f.scope.beginGrantCommit(request)); assert.equal(reads, 0); assert.equal(f.scope.diagnostic().unsafe, true);
  assert.throws(() => f.scope.beginGrantCommit({grantAbsent: true, requestSha256: digest}));
  const g = journalHarness(), paths = [g.plan.intakePath]; Object.defineProperty(paths, '0', {enumerable: true, get() {reads++; return g.plan.intakePath;}});
  assert.throws(() => g.journal.before({kind: 'INTAKE_CREATE', paths, requestSha256: digest})); assert.equal(reads, 0);
  assert.equal(g.journal.diagnostic().unsafe, true);
});
test('constructor closes only a validated owned descriptor once and retains primary plus closure failures', () => {
  for (const mode of ['open-throws', 'invalid-negative', 'invalid-string', 'invalid-nan', 'short', 'fsync', 'both-fail']) {
    const f = journalHarness({construct: false}), closes = [];
    const io = {openSync() {if (mode === 'open-throws') throw Error('PRIVATE OPEN'); if (mode === 'invalid-negative') return -1;
      if (mode === 'invalid-string') return '3'; if (mode === 'invalid-nan') return NaN; return 7;},
      writeSync(fd, bytes) {return ['short', 'both-fail'].includes(mode) ? bytes.length - 1 : bytes.length;},
      fsyncSync() {if (mode === 'fsync') throw Error('PRIVATE FSYNC');},
      closeSync(fd) {closes.push(fd); if (mode === 'both-fail') throw Error('PRIVATE CLOSE');}};
    let error; try {createDocumentFlowJournal(f.plan, io);} catch (caught) {error = caught;}
    assert.ok(error); assert.equal(error.message, 'P6_DOCUMENT_JOURNAL_FAILED');
    assert.deepEqual(closes, ['short', 'fsync', 'both-fail'].includes(mode) ? [7] : []);
    assert.equal(error.primary, mode === 'open-throws' ? 'OPEN' : mode.startsWith('invalid') ? 'OPEN_INVALID' : mode === 'fsync' ? 'FSYNC' : 'WRITE');
    assert.deepEqual(error.closureFailures, mode === 'both-fail' ? ['CLOSE_FAILED'] : []);
    assert.throws(() => createDocumentFlowJournal(f.plan, io)); assert.equal(closes.length, ['short', 'fsync', 'both-fail'].includes(mode) ? 1 : 0);
  }
});
test('swallowed constructor reentry in open write or fsync poisons construction and closes the sole descriptor', () => {
  for (const phase of ['open', 'write', 'fsync']) {
    const f = journalHarness({construct: false}); let opens = 0, closes = 0;
    const reenter = point => {if (point === phase) {try {createDocumentFlowJournal(f.plan, io);} catch {}}};
    const io = {openSync() {opens++; reenter('open'); return 11;}, writeSync(fd, bytes) {reenter('write'); return bytes.length;},
      fsyncSync() {reenter('fsync');}, closeSync(fd) {assert.equal(fd, 11); closes++;}};
    assert.throws(() => createDocumentFlowJournal(f.plan, io)); assert.equal(opens, 1); assert.equal(closes, 1);
  }
});
test('reentrant scope close is deferred until journal settles and never strands or double-closes its descriptor', () => {
  for (const closeThrows of [false, true]) {
    const f = journalHarness({construct: false}); let scope, closes = 0;
    const io = {openSync: () => 13, writeSync(fd, bytes) {if (scope) {try {scope.close();} catch {}} return bytes.length;},
      fsyncSync() {}, closeSync(fd) {assert.equal(fd, 13); closes++; if (closeThrows) throw Error('PRIVATE CLOSE');}};
    const journal = createDocumentFlowJournal(f.plan, io); scope = createDocumentFlowIssuerScope({plan: f.plan, journal, Timestamp: Stamp});
    assert.throws(() => scope.beginSeed(digest)); assert.equal(closes, 1); assert.equal(journal.diagnostic().ownsDescriptor, false);
    assert.equal(scope.diagnostic().closed, true); assert.equal(scope.diagnostic().unsafe, true); assert.equal(scope.diagnostic().primaryPhase, 'NEW');
    assert.ok(scope.diagnostic().closureFailures.includes('BUSY_CLOSE')); scope.close(); journal.close(); assert.equal(closes, 1);
    if (closeThrows) assert.deepEqual(journal.diagnostic().closureFailures, ['CLOSE_FAILED']);
  }
});
test('grant timestamps need not equal commit time but cannot precede the seed version', () => {
  const f = seededScope(); f.scope.allocateGrant('grant-1'); f.scope.beginGrantCommit({grantAbsent: true, requestSha256: digest});
  f.scope.grantCommitted({requestSha256: digest, responseSha256: digest, grantCreated: true,
    grantUpdateTime: new Stamp(1, 0), intakeUpdateTime: new Stamp(2, 0), commitTime: new Stamp(3, 0)});
  assert.equal(f.scope.diagnostic().phase, 'GRANT_COMMITTED'); assert.equal(f.scope.diagnostic().ownershipCredit, false);
});
test('session admission requires exact create-only object precondition before journaling dispatch', () => {
  for (const preconditionOpts of [undefined, {ifGenerationMatch:1}, {ifGenerationMatch:'0'}, {ifGenerationMatch:0,unexpected:true}]) {
    const f=seededScope(), paths=f.scope.allocateGrant('grant-1');
    f.scope.beginGrantCommit({grantAbsent:true,requestSha256:digest});
    f.scope.grantCommitted({requestSha256:digest,responseSha256:digest,grantCreated:true,
      grantUpdateTime:new Stamp(2,0),intakeUpdateTime:new Stamp(2,0),commitTime:new Stamp(2,0)});
    const spec={metadata:{contentType:f.plan.file.contentType,cacheControl:'private, no-store, max-age=0',
      contentDisposition:'attachment; filename="'+f.plan.file.name+'"',metadata:{palUploadAuthorization:'grant-1',palSecurityStatus:'quarantine'}},origin:'*'};
    if(preconditionOpts!==undefined)spec.preconditionOpts=preconditionOpts;
    const before=f.rows.length;
    assert.throws(()=>f.scope.beginSession({bucket:f.plan.sourceBucket,path:paths.sourcePath,spec}));
    assert.equal(f.rows.length,before);assert.equal(f.scope.diagnostic().unsafe,true);
    assert.equal(f.scope.diagnostic().ownershipCredit,false);
  }
});
