import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
import {buildUploadReceiptCandidate} from '../tools/package6-upload-receipt-candidate.mjs';
import {buildUploadReceiptReaderSource} from '../tools/package6-upload-receipt-reader-source.mjs';
import {createUploadAssemblyFixture,Stamp,SERVER,DELETE} from './helpers/package6-upload-runtime-fixture.mjs';
import {uploadProviderFixture} from './helpers/package6-upload-provider-fixture.mjs';
import {createUploadFlowFixtureDriver} from '../tools/package6-upload-flow-runtime-driver.mjs';
const require = createRequire(import.meta.url), policy = require('../functions-public-intake/public-upload-receipt-candidate.js');
const hash = value => createHash('sha256').update(value).digest('hex');
const clone = value => Array.isArray(value) ? value.map(clone) : value && typeof value === 'object' ? Object.fromEntries(Object.entries(value).map(([k, v]) => [k, clone(v)])) : value;
const denied = promise => assert.rejects(promise, error => error.code === 'failed-precondition' && error.message === 'The protected upload remains unconfirmed.');
function fixture() {
  let now = Date.parse('2026-11-09T04:00:00Z'), mode = 'enabled', project = 'pal-safety-hub-staging', hook = () => {};
  const expires = now + 60000, reads = [], counts = {writes: 0, storage: 0, queue: 0, signing: 0, grants: 0};
  const data = {intakeId: 'synthetic-intake', authorizationId: 'grant-original-001', token: 'synthetic-intake-secret', grantToken: 'synthetic-grant-secret', expirationDate: '', notes: 'Synthetic original note'};
  const path = `quarantine/newHireIntakes/${data.intakeId}/payrollIdUploads/${data.authorizationId}.pdf`;
  const identity = {path, generation: '123', size: 9, contentType: 'application/pdf', sha256: hash('synthetic file')};
  const record = {path, objectIdentity: identity, securityStatus: 'quarantined', malwareScanStatus: 'pending', downloadable: false};
  const rows = {
    intake: {publicAccess: {tokenHash: hash(data.token), expiresAt: {toMillis: () => expires + 60000}}},
    grant: {intakeId: data.intakeId, folder: 'payrollIdUploads', path, state: 'quarantined', usedAt: {synthetic: true}, objectIdentity: identity,
      grantTokenHash: hash(data.grantToken), expiresAt: {toMillis: () => expires}, finalizationReceipt: policy.createUploadCompletionReceipt({request: data, record, totalCount: 1})},
    vault: {payrollIdFiles: [record]}
  };
  class ClockDate extends Date {constructor(...args) {super(...(args.length ? args : [now]));} static now() {return now;}}
  class HttpsError extends Error {constructor(code, message) {super(message); this.code = code;}}
  const bundle = buildUploadReceiptReaderSource(), module = {exports: {}};
  vm.runInNewContext(bundle.source, {module, exports: module.exports, Date: ClockDate, Buffer,
    require: name => {if (name === 'node:crypto') return require(name); assert.equal(name, './public-upload-receipt-candidate'); return policy;}}, {timeout: 1000});
  const options = {HttpsError, readProjectId: () => project, readActivationMode: () => mode,
    readDocument: async (collection, id) => {
      assert.ok(['newHireIntakes', 'publicIntakeUploadAuthorizations', 'sensitiveIntakeVaults'].includes(collection));
      const key = collection === 'newHireIntakes' ? 'intake' : collection === 'sensitiveIntakeVaults' ? 'vault' : 'grant';
      const expected = key === 'grant' ? data.authorizationId : data.intakeId;
      reads.push({collection, id}); const value = id === expected ? clone(rows[key]) : undefined;
      await hook(key, reads.length);
      return {exists: value !== undefined, data: () => value};
    }};
  const create = () => module.exports.createUploadReceiptReaderCandidate(options);
  return {bundle, rows, data, options, reads, counts, create, reader: create(), mode: value => {mode = value;}, project: value => {project = value;},
    time: value => {now = value;}, expires, onRead: fn => {hook = fn;}};
}

test('inert reader confirms the exact committed original grant with read-only historical output', async () => {
  const f = fixture(); assert.equal(f.reads.length, 0);
  const result = await f.reader.confirm({data: f.data}); assert.equal(result.replayed, true); assert.equal(result.status, 'quarantined');
  assert.equal(result.scanQueueStatus, 'check-current-status'); assert.equal(result.record.malwareScanStatus, 'pending'); assert.equal(result.record.downloadable, false);
  assert.ok(Object.isFrozen(result) && Object.isFrozen(result.record)); assert.equal(f.reads.length, 5);
  assert.deepEqual(f.counts, {writes: 0, storage: 0, queue: 0, signing: 0, grants: 0});
  assert.doesNotMatch(JSON.stringify(result), /secret|Synthetic original note|objectIdentity|sha256|https:/);
});

test('issued uncommitted and unknown grants never enter the finalizer mutation path', async () => {
  for (const mutate of [f => {f.rows.grant.state = 'issued'; delete f.rows.grant.usedAt;}, f => {f.rows.grant.state = 'issued';},
    f => {delete f.rows.grant.usedAt;}, f => {f.rows.grant.state = 'unexpected';}]) {
    const f = fixture(); mutate(f); await denied(f.reader.confirm({data: f.data}));
    assert.deepEqual(f.counts, {writes: 0, storage: 0, queue: 0, signing: 0, grants: 0});
  }
});

test('wrong missing cross-intake and changed original request or capability deny', async () => {
  for (const delta of [{token: 'wrong'}, {grantToken: 'wrong'}, {intakeId: 'other'}, {authorizationId: 'other-grant'}, {authorizationId: '../escape'},
    {intakeId: 'nested/path'}, {notes: 'Changed'}, {expirationDate: '2027-01-01'}, {token: ''}, {grantToken: ''}]) {
    const f = fixture(); await denied(f.reader.confirm({data: {...f.data, ...delta}}));
  }
  for (const mutate of [f => {f.rows.intake.archived = true;}, f => {f.rows.intake.packetSubmitted = true;}, f => {f.rows.intake.status = 'Good To Work';},
    f => {f.rows.intake.publicAccess.revokedAt = {synthetic: true};}, f => {f.rows.intake.publicAccess.expiresAt = {toMillis: () => 0};},
    f => {f.rows.grant.expiresAt = {toMillis: () => 0};}, f => {f.rows.grant.intakeId = 'other';}, f => {delete f.rows.intake;}]) {
    const f = fixture(); mutate(f); await denied(f.reader.confirm({data: f.data}));
  }
});

test('missing or altered receipt and ambiguous or changed protected identity deny without backfill', async () => {
  for (const mutate of [f => {delete f.rows.grant.finalizationReceipt;}, f => {f.rows.grant.finalizationReceipt.version = 2;},
    f => {f.rows.grant.finalizationReceipt.record.downloadable = true;}, f => {f.rows.grant.finalizationReceipt.totalCount = 13;},
    f => {f.rows.vault.payrollIdFiles = [];}, f => {f.rows.vault.payrollIdFiles.push(clone(f.rows.vault.payrollIdFiles[0]));},
    f => {f.rows.vault.payrollIdFiles[0] = {...f.rows.vault.payrollIdFiles[0], objectIdentity: {...f.rows.vault.payrollIdFiles[0].objectIdentity, generation: '124'}};}]) {
    const f = fixture(); mutate(f); await denied(f.reader.confirm({data: f.data})); assert.equal(f.counts.writes, 0);
  }
});

test('activation project and authority are checked after awaits, including final grant expiry', async () => {
  for (const stop of [1, 2, 3, 4, 5]) {
    const f = fixture(); f.onRead((_key, index) => {if (index === stop) f.mode('disabled');}); await denied(f.reader.confirm({data: f.data}));
  }
  const disabled = fixture(); disabled.mode('disabled'); await denied(disabled.reader.confirm({get data() {throw Error('PRIVATE');}})); assert.equal(disabled.reads.length, 0);
  const wrong = fixture(); wrong.project('production'); await denied(wrong.reader.confirm({data: wrong.data})); assert.equal(wrong.reads.length, 0);
  const revoked = fixture(); revoked.onRead((_key, index) => {if (index === 4) revoked.rows.intake.publicAccess.revokedAt = {synthetic: true};}); await denied(revoked.reader.confirm({data: revoked.data}));
  const expired = fixture(); expired.onRead((_key, index) => {if (index === 5) expired.time(expired.expires + 1);}); await denied(expired.reader.confirm({data: expired.data}));
  const secret = fixture(); secret.onRead((_key, index) => {if (index === 3) secret.rows.grant.grantTokenHash = hash('changed');}); await denied(secret.reader.confirm({data: secret.data}));
});

test('clean failed and in-progress scans cannot turn historical confirmation into release authority', async () => {
  for (const state of ['scan-queued', 'scan-result-recording', 'scan-clean', 'scan-manual-review', 'scan-queue-failed']) {
    const f = fixture(); f.rows.grant.state = state; f.rows.vault.payrollIdFiles[0].malwareScanStatus = state === 'scan-clean' ? 'clean' : 'error';
    const result = await f.reader.confirm({data: f.data}); assert.equal(result.record.downloadable, false); assert.equal(result.record.malwareScanStatus, 'pending');
  }
});

test('fresh reader with supplied original secrets confirms a lost acknowledgement without another record or processing action', async () => {
  const f = fixture(); const before = JSON.stringify(f.rows);
  await f.reader.confirm({data: f.data}); // Model dropped reply; no provider side effect.
  const reconstructed = f.create(), result = await reconstructed.confirm({data: {...f.data}});
  assert.equal(result.replayed, true); assert.equal(f.rows.vault.payrollIdFiles.length, 1); assert.equal(JSON.stringify(f.rows), before);
  assert.deepEqual(f.counts, {writes: 0, storage: 0, queue: 0, signing: 0, grants: 0});
  await denied(f.create().confirm({data: {intakeId: f.data.intakeId, authorizationId: f.data.authorizationId}}));
});

test('reader confirms the actual composed finalizer commit after a discarded reply without any further writes or object calls',async()=>{
  const f=createUploadAssemblyFixture(),assembly=f.create(),provider=uploadProviderFixture({assembly});
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const FieldValue={serverTimestamp:()=>SERVER,delete:()=>DELETE};
  const driver=createUploadFlowFixtureDriver({assembly,FirestoreType:Object.getPrototypeOf(f.db).constructor,Timestamp:Stamp,FieldValue,HttpsError,
    app:provider.app,provider:provider.provider,FileType:provider.options.FileType,StorageType:provider.options.StorageType,methods:provider.methods});
  try{
    await driver.seedAndCreate();await driver.finalize(); // Deliberately discard application acknowledgement.
    const bundle=buildUploadReceiptReaderSource(),module={exports:{}};
    vm.runInNewContext(bundle.source,{module,exports:module.exports,Buffer,require:name=>name==='node:crypto'?require(name):policy},{timeout:1000});
    const ports={HttpsError,readActivationMode:()=> 'enabled',readProjectId:()=> 'pal-safety-hub-staging',
      readDocument:(collection,id)=>assembly.capture.doc(collection+'/'+id).get()};
    const before={writes:f.calls(),objects:provider.calls.length,rows:JSON.stringify([...f.rows]),journal:f.journal.length};
    for(let i=0;i<2;i++){
      const fresh=module.exports.createUploadReceiptReaderCandidate(ports);
      const receipt=await fresh.confirm({data:{...assembly.plan.request}});
      assert.equal(receipt.replayed,true);assert.equal(receipt.status,'quarantined');assert.equal(receipt.record.downloadable,false);
      assert.equal(receipt.scanQueueStatus,'check-current-status');
    }
    assert.deepEqual({writes:f.calls(),objects:provider.calls.length,rows:JSON.stringify([...f.rows]),journal:f.journal.length},before);
    assert.equal(provider.removed.size,0);
  }finally{driver.close();}
});

test('source pins and exact read-only ports refuse drift, extra capabilities and leaking provider errors', async () => {
  assert.throws(() => buildUploadReceiptReaderSource(() => buildUploadReceiptCandidate().source + ' '), /SOURCE_DRIFT/);
  assert.throws(() => buildUploadReceiptReaderSource(undefined, () => Buffer.from('changed')), /SOURCE_DRIFT/);
  const f = fixture(); assert.equal(f.bundle.manifest.executionReady, false); assert.equal(f.bundle.manifest.inputs.length, 3);
  assert.doesNotMatch(f.bundle.source, /admin\.storage|runTransaction|queueInitialScan|authorizationRef\.update\(|getSignedUrl|createUploadCompletionReceipt|initializeApp/);
  f.options.storage = () => {}; assert.throws(() => f.create(), /PORTS_DENIED/); delete f.options.storage;
  let rawReads = 0; const raw = {get message() {rawReads++; throw Error('PRIVATE');}};
  f.options.readDocument = async () => {throw raw;}; await denied(f.create().confirm({data: f.data})); assert.equal(rawReads, 0);
  const accessor = {...f.options}; Object.defineProperty(accessor, 'readDocument', {get() {rawReads++; throw raw;}, enumerable: true});
  const module = {exports: {}};
  vm.runInNewContext(f.bundle.source, {module, exports: module.exports, require: name => name === 'node:crypto' ? require(name) : policy, Buffer}, {timeout: 1000});
  assert.throws(() => module.exports.createUploadReceiptReaderCandidate(accessor), /PORTS_DENIED/); assert.equal(rawReads, 0);
});
