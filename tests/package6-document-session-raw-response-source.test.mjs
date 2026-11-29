// New offline codec/contract boundary only. No dependency evaluation, HTTP,
// SDK, old full-journey suites, filesystem writes or native qualification.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {projectDocumentSessionRawResponse as project, DOCUMENT_SESSION_RAW_RESPONSE_SOURCE as source} from '../tools/package6-document-session-raw-response-source.mjs';
import {createDocumentFlowSessionContract, DOCUMENT_SESSION_SOURCE} from '../tools/package6-document-flow-runtime-session-contract.mjs';
const uri = 'https://storage.googleapis.com/upload/synthetic?upload_id=private-fixture-only';
const denied = {message: 'P6_DOCUMENT_SESSION_RAW_RESPONSE_DENIED'};
const raw = (...pairs) => ({status: 200, rawHeaders: pairs});
const hash = value => createHash('sha256').update(value).digest('hex');

function contract() {
  const owner = 'p6document-' + 'e'.repeat(32), grant = 'synthetic-grant', bucket = 'synthetic-source';
  const c = createDocumentFlowSessionContract({source: DOCUMENT_SESSION_SOURCE, owner, sourceBucket: bucket, authorizationId: grant});
  const invocation = '12345678-1234-4567-89ab-123456789abc';
  const token = c.observeRequest({method: 'POST', url: `https://storage.googleapis.com/upload/storage/v1/b/${bucket}/o`,
    params: {name: `quarantine/newHireIntakes/${owner}/payrollIdUploads/${grant}.pdf`, uploadType: 'resumable', ifGenerationMatch: 0},
    data: {cacheControl: 'private, no-store, max-age=0', contentDisposition: 'attachment; filename="synthetic-document.pdf"',
      metadata: {palUploadAuthorization: grant, palSecurityStatus: 'quarantine'}},
    headers: {'X-Upload-Content-Type': 'application/pdf', Origin: '*', 'User-Agent': 'source-only-fixture',
      'x-goog-api-client': `gl-node/22.23.2 gccl/8.4.0-cjs gccl-invocation-id/${invocation}`, 'x-goog-gcs-idempotency-token': invocation}});
  return {c, token};
}

test('retained text confirms raw capture precedes lossy filtering and proxied header normalization', () => {
  const base = 'C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/node-fetch@3.3.2/node_modules/node-fetch/src/';
  const index = fs.readFileSync(base + 'index.js', 'utf8'), headers = fs.readFileSync(base + 'headers.js', 'utf8');
  assert.equal(hash(index), source.nodeFetchIndexSha256); assert.equal(hash(headers), source.nodeFetchHeadersSha256);
  assert.ok(index.indexOf('const headers = fromRawHeaders(response_.rawHeaders);') < index.indexOf('response = new Response(body, responseOptions);'));
  assert.ok(headers.includes('return new Proxy(this, {')); assert.ok(headers.includes("let value = values.join(', ');"));
  assert.ok(headers.includes('.filter(([name, value]) => {')); assert.ok(headers.includes('result[key] = this.getAll(key);'));
});

test('bounded raw pairs compose with the existing exact request/response/returned-URI contract', () => {
  const input = raw('Date', 'Tue, 17 Nov 2026 00:00:00 GMT', 'Location', uri, 'Content-Length', '0');
  const projection = project(input), {c, token} = contract();
  input.rawHeaders[3] = 'changed'; input.status = 308;
  assert.equal(projection.locationHeaders[0].value, uri);
  assert.ok(Object.isFrozen(projection) && Object.isFrozen(projection.locationHeaders) && Object.isFrozen(projection.locationHeaders[0]));
  const responseToken = c.observeResponse(token, projection), result = c.observeReturnedUri(responseToken, uri); c.close();
  assert.equal(result.modelAssociationMatched, true);
  for (const k of ['nativeQualified', 'executionReady', 'ownershipCredit', 'cleanupReady']) {
    assert.equal(result[k], false); assert.equal(source[k], false);
  }
  assert.equal(JSON.stringify(c.diagnostic()).includes(uri), false);
});

test('duplicate or malformed raw headers cannot be filtered, merged or coerced into a session', () => {
  for (const input of [raw('Location', uri, 'location', uri), raw('LOCATION', uri, 'Location', uri + '-other'),
    raw('Location', uri, 'bad name', 'discard-me'), raw('Location', uri, 'X-Value', 'bad\r\nvalue'),
    raw('Content-Length', '0'), raw('Location', uri, 'odd'), {status: 308, rawHeaders: ['Location', uri]},
    raw('Location', {toString() {throw Error('MUST_NOT_COERCE');}})]) assert.throws(() => project(input), denied);
});

test('native-shaped instances, proxies, accessors and sparse/extended arrays remain denied without invoking them', () => {
  let invoked = 0;
  const trap = new Proxy({}, {get() {invoked++;}, getPrototypeOf() {invoked++;}, ownKeys() {invoked++;}});
  class ResponseShape {get status() {invoked++; return 200;} get headers() {invoked++; return trap;}}
  const accessor = {status: 200, get rawHeaders() {invoked++; return ['Location', uri];}};
  const array = ['Location', uri]; Object.defineProperty(array, '1', {get() {invoked++; return uri;}});
  const sparse = new Array(2), extended = ['Location', uri]; extended.extra = 'not-admitted';
  for (const input of [trap, new ResponseShape(), accessor, {status: 200, rawHeaders: trap},
    {status: 200, rawHeaders: array}, {status: 200, rawHeaders: sparse}, {status: 200, rawHeaders: extended}])
    assert.throws(() => project(input), denied);
  assert.equal(invoked, 0);
});

test('header count, per-value and total size caps apply before response acceptance', () => {
  const tooMany = raw('Location', uri, ...Array.from({length: 32}, () => ['X', '']).flat());
  const hugeArray = []; hugeArray.length = 1000000;
  for (const input of [tooMany, raw('Location', uri, 'X', 'x'.repeat(8193)),
    raw('Location', uri, 'X-A', 'x'.repeat(8192), 'X-B', 'x'.repeat(8192)),
    {status: 200, rawHeaders: hugeArray}]) assert.throws(() => project(input), denied);
  const {c, token} = contract();
  assert.throws(() => c.observeResponse(token, project(raw('Location', 'https://example.invalid/a https://example.invalid/b'))));
  assert.equal(c.diagnostic().modelAssociationMatched, false);
});
