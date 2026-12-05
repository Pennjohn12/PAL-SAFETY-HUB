import test from 'node:test';
import assert from 'node:assert/strict';
import {createDocumentFlowSessionContract, DOCUMENT_SESSION_SOURCE} from '../tools/package6-document-flow-runtime-session-contract.mjs';

const owner = 'p6document-' + 'c'.repeat(32), bucket = 'synthetic-source-bucket', grant = 'issued-model-grant';
const invocation = '12345678-1234-4567-89ab-123456789abc';
const uri = 'https://storage.googleapis.com/upload/storage/v1/b/synthetic-source-bucket/o?upload_id=synthetic-secret-123';
const config = () => ({source: {...DOCUMENT_SESSION_SOURCE}, owner, sourceBucket: bucket, authorizationId: grant});
const contract = () => createDocumentFlowSessionContract(config());
const request = () => ({method: 'POST', url: `https://storage.googleapis.com/upload/storage/v1/b/${bucket}/o`,
  params: {name: `quarantine/newHireIntakes/${owner}/payrollIdUploads/${grant}.pdf`, uploadType: 'resumable', ifGenerationMatch: 0},
  data: {cacheControl: 'private, no-store, max-age=0', contentDisposition: 'attachment; filename="synthetic-document.pdf"',
    metadata: {palUploadAuthorization: grant, palSecurityStatus: 'quarantine'}},
  headers: {'X-Upload-Content-Type': 'application/pdf', Origin: '*', 'User-Agent': 'synthetic-model-agent',
    'x-goog-api-client': `gl-node/22.23.2 gccl/8.4.0-cjs gccl-invocation-id/${invocation}`, 'x-goog-gcs-idempotency-token': invocation}});
const response = (value = uri) => ({status: 200, locationHeaders: [{name: 'Location', value}]});
const pending = () => {const c = contract(); return {c, token: c.observeRequest(request())};};
const returned = (value = uri) => {const f = pending(); return {...f, receipt: f.c.observeResponse(f.token, response(value))};};
function denied(c, action) {
  assert.throws(action, {message: 'P6_DOCUMENT_SESSION_CONTRACT_DENIED'});
  assert.equal(c.diagnostic().unsafe, true);
  assert.equal(c.diagnostic().modelAssociationMatched, false);
  assert.throws(() => c.observeRequest(request()), {message: 'P6_DOCUMENT_SESSION_CONTRACT_DENIED'});
}

test('one synthetic POST, Location and exact returned URI associate without secrets or native credit', () => {
  const f = returned(), result = f.c.observeReturnedUri(f.receipt, uri);
  assert.equal(result.modelAssociationMatched, true);
  for (const key of ['requestSha256', 'responseSha256', 'uriSha256']) assert.match(result[key], /^[a-f0-9]{64}$/);
  f.c.close(); f.c.close(); assert.equal(f.c.diagnostic().closed, true);
  for (const value of [result, f.c.diagnostic()]) for (const key of ['executionReady', 'nativeQualified', 'ownershipCredit', 'cleanupReady']) assert.equal(value[key], false);
  const report = JSON.stringify({result, diagnostic: f.c.diagnostic()});
  for (const secret of [uri, 'synthetic-secret-123', invocation, grant, bucket, owner, 'synthetic-model-agent', 'synthetic-document.pdf']) assert.equal(report.includes(secret), false);
  assert.equal(typeof f.c.cleanup, 'undefined'); assert.equal(typeof f.c.dispatch, 'undefined');
  assert.ok(f.c.diagnostic().missing.includes('JOURNAL_BEFORE_DISPATCH_ASSOCIATION'));
});

test('source and current-bundle declarations reject drift without inspecting or importing native SDK', () => {
  for (const key of Object.keys(DOCUMENT_SESSION_SOURCE)) {
    const input = config(); input.source[key] = '0'.repeat(64);
    assert.throws(() => createDocumentFlowSessionContract(input), {message: 'P6_DOCUMENT_SESSION_CONTRACT_DENIED'});
  }
  for (const change of [x => {x.extra = true;}, x => {x.source.extra = true;}, x => {x.owner = '../elsewhere';}, x => {x.authorizationId = 'a/b';}, x => {x.sourceBucket = 'https://other';},
    x => {x.owner += '\n';}, x => {x.sourceBucket += '\n';}, x => {x.authorizationId += '\n';}]) {
    const input = config(); change(input); assert.throws(() => createDocumentFlowSessionContract(input));
  }
});

test('configuration accessors and proxies cannot run side effects during construction', () => {
  for (const site of ['root', 'source']) {
    const input = config(), object = site === 'root' ? input : input.source; let calls = 0;
    Object.defineProperty(object, Object.keys(object)[0], {enumerable: true, get() {calls++; return 'bad';}});
    assert.throws(() => createDocumentFlowSessionContract(input)); assert.equal(calls, 0);
  }
  {let calls = 0; const input = new Proxy(config(), {getPrototypeOf() {calls++; return Object.prototype;}});
    assert.throws(() => createDocumentFlowSessionContract(input)); assert.equal(calls, 0);}
});

test('exact request, path, create-only and metadata transformations are enforced', () => {
  const changes = [x => {x.method = 'PUT';}, x => {x.url += '?override=1';}, x => {x.url = x.url.replace('storage.googleapis.com', 'other.invalid');},
    x => {x.params.name += 'other';}, x => {x.params.uploadType = 'multipart';}, x => {x.params.ifGenerationMatch = '0';}, x => {x.params.ifGenerationMatch = -0;},
    x => {delete x.params.ifGenerationMatch;}, x => {x.params.generation = '1';}, x => {x.params.userProject = 'other';}, x => {x.params.predefinedAcl = 'publicRead';},
    x => {x.data.contentType = 'application/pdf';}, x => {x.data.contentLength = 9;}, x => {x.data.cacheControl = 'public';},
    x => {x.data.contentDisposition = 'inline';}, x => {x.data.metadata.palUploadAuthorization = 'wrong';}, x => {x.data.metadata.palSecurityStatus = 'clean';},
    x => {x.data.metadata.extra = 'bad';}, x => {x.validateStatus = () => true;}, x => {x.retry = true;}];
  for (const change of changes) {const c = contract(), input = request(); change(input); denied(c, () => c.observeRequest(input));}
});

test('only exact bounded source decoration headers are accepted, without credential or length extras', () => {
  const changes = [x => {x.Authorization = 'secret';}, x => {x.Cookie = 'secret';}, x => {x['x-goog-encryption-key'] = 'secret';},
    x => {x['X-Upload-Content-Length'] = '9';}, x => {x.origin = '*';}, x => {delete x.Origin;}, x => {x.Origin = 'https://other';},
    x => {x['X-Upload-Content-Type'] = 'text/plain';}, x => {x['User-Agent'] = 'a'.repeat(257);}, x => {x['User-Agent'] = 5;},
    x => {x['User-Agent'] = 'a\r\nb';}, x => {x['x-goog-api-client'] = 'a'.repeat(513);}, x => {x['x-goog-api-client'] = 'gccl/8.5.0-cjs';},
    x => {x['x-goog-api-client'] += ' gccl-invocation-id/wrong';}, x => {x['x-goog-gcs-idempotency-token'] = 'bad';},
    x => {x['x-goog-gcs-idempotency-token'] = invocation.replace('12345678', '87654321');}];
  for (const change of changes) {const c = contract(), input = request(); change(input.headers); denied(c, () => c.observeRequest(input));}
});

test('deep request accessors, proxies and custom serialization cannot execute reentry or coercion', () => {
  for (const target of ['root', 'params', 'data', 'metadata', 'headers']) {
    const c = contract(), input = request(); let called = 0;
    const object = target === 'root' ? input : target === 'metadata' ? input.data.metadata : input[target];
    const key = Object.keys(object)[0]; Object.defineProperty(object, key, {enumerable: true, get() {called++; c.close(); return 'bad';}});
    denied(c, () => c.observeRequest(input)); assert.equal(called, 0);
  }
  {const c = contract(); let calls = 0; const input = new Proxy(request(), {getPrototypeOf() {calls++; return Object.prototype;}});
    denied(c, () => c.observeRequest(input)); assert.equal(calls, 0);}
  {const c = contract(), input = request(); let calls = 0; input.headers['User-Agent'] = {toString() {calls++; return 'ok';}};
    denied(c, () => c.observeRequest(input)); assert.equal(calls, 0);}
  for (const change of [x => {Object.setPrototypeOf(x.params, {extra: true});}, x => {Object.defineProperty(x.data, 'extra', {value: true});}, x => {x.headers[Symbol('extra')] = true;}, x => {x.toJSON = () => ({});}]) {
    const c = contract(), input = request(); change(input); denied(c, () => c.observeRequest(input));
  }
});

test('snapshots retain no mutable caller config, nested request or response references', () => {
  const input = config(), c = createDocumentFlowSessionContract(input), req = request();
  input.source.bundleSha256 = 'bad'; input.authorizationId = 'wrong'; input.sourceBucket = 'other';
  const token = c.observeRequest(req), before = c.diagnostic().requestSha256;
  req.data.metadata.palUploadAuthorization = 'wrong'; req.params.ifGenerationMatch = 99; req.headers.Origin = 'other';
  const resp = response(), rt = c.observeResponse(token, resp); resp.locationHeaders[0].value = 'https://changed.invalid/';
  const result = c.observeReturnedUri(rt, uri); assert.equal(result.requestSha256, before);
  const standard = returned(); assert.equal(result.requestSha256, standard.c.diagnostic().requestSha256);
  assert.ok(Object.isFrozen(result)); assert.ok(Object.isFrozen(c.diagnostic().failures));
});

test('response status200 is synthetic-only; 308, redirects, errors and other success statuses deny', () => {
  for (const status of [0, 199, 201, 204, 206, 299, 301, 302, 307, 308, 400, 403, 404, 429, 500, '200', null, NaN]) {
    const f = pending(); denied(f.c, () => f.c.observeResponse(f.token, {...response(), status}));
    assert.equal(f.c.diagnostic().unresolvedRequest, true);
  }
});

test('missing, duplicate, malformed or accessor-backed Location projections deny without getter calls', () => {
  const changes = [x => {x.locationHeaders = [];}, x => {x.locationHeaders.push({name: 'location', value: uri});},
    x => {x.locationHeaders = {location: uri};}, x => {x.locationHeaders[0].name = 'other';}, x => {x.locationHeaders[0].extra = 'bad';},
    x => {x.extra = true;}, x => {delete x.status;}, x => {x.locationHeaders[0].value = null;}, x => {x.locationHeaders.length = 2;},
    x => {Object.defineProperty(x.locationHeaders, 'extra', {value: true});}];
  for (const change of changes) {const f = pending(), input = response(); change(input); denied(f.c, () => f.c.observeResponse(f.token, input));}
  for (const site of ['status', 'array', 'header']) {
    const f = pending(), input = response(); let calls = 0;
    const target = site === 'status' ? input : site === 'array' ? input.locationHeaders : input.locationHeaders[0];
    Object.defineProperty(target, site === 'status' ? 'status' : site === 'array' ? '0' : 'value', {enumerable: true, get() {calls++; f.c.close(); return uri;}});
    denied(f.c, () => f.c.observeResponse(f.token, input)); assert.equal(calls, 0);
  }
});

test('unsafe-shaped session URIs deny and endpoint qualification stays explicitly missing', () => {
  for (const value of ['http://storage.googleapis.com/x', 'https://user:password@storage.googleapis.com/x', 'https://storage.googleapis.com/x#fragment',
    'https://storage.googleapis.com/x#', 'https://@storage.googleapis.com/x', ' https://storage.googleapis.com/x', 'https://storage.googleapis.com/x\n',
    'https://storage.googleapis.com/x y', 'https:\\storage.googleapis.com/x', 'https://storage.googleapis.com/' + 'x'.repeat(8192), '', 'not-url']) {
    const f = pending(); denied(f.c, () => f.c.observeResponse(f.token, response(value)));
    assert.equal(JSON.stringify(f.c.diagnostic()).includes('password'), false);
  }
  const f = returned('https://unqualified.invalid/session');
  const result = f.c.observeReturnedUri(f.receipt, 'https://unqualified.invalid/session');
  assert.equal(result.executionReady, false); assert.ok(f.c.diagnostic().missing.includes('NATIVE_ENDPOINT_AND_DATABASE_ISOLATION'));
});

test('returned URI comparison is byte-exact, never URL normalization or a detached response', () => {
  for (const pair of [['https://storage.googleapis.com:443/x', 'https://storage.googleapis.com/x'],
    ['https://storage.googleapis.com/x?a=1&b=2', 'https://storage.googleapis.com/x?b=2&a=1'], [uri, uri + 'changed']]) {
    const f = returned(pair[0]); denied(f.c, () => f.c.observeReturnedUri(f.receipt, pair[1]));
  }
  const f = returned(); denied(f.c, () => f.c.observeReturnedUri({}, uri));
});

test('opaque tokens are single-use and cross-instance, repeated, out-of-order and late events poison', () => {
  {const a = pending(), b = pending(); assert.deepEqual(a.token, b.token); assert.notEqual(a.token, b.token);
    denied(a.c, () => a.c.observeResponse(b.token, response()));}
  {const f = pending(); denied(f.c, () => f.c.observeRequest(request()));}
  {const c = contract(); denied(c, () => c.observeResponse({}, response()));}
  {const f = pending(); denied(f.c, () => f.c.observeReturnedUri(f.token, uri));}
  {const f = returned(); denied(f.c, () => f.c.observeResponse(f.token, response()));}
  {const f = returned(); f.c.observeReturnedUri(f.receipt, uri); denied(f.c, () => f.c.observeReturnedUri(f.receipt, uri));}
  {const f = returned(); f.c.observeReturnedUri(f.receipt, uri); f.c.close(); denied(f.c, () => f.c.observeResponse(f.token, response()));}
});

test('lost acknowledgement and incomplete close remain terminal and cannot erase uncertainty', () => {
  for (const mode of ['request', 'response']) {
    const f = mode === 'request' ? pending() : returned();
    assert.throws(() => f.c.close(), {message: 'P6_DOCUMENT_SESSION_CONTRACT_DENIED'});
    f.c.close(); assert.equal(f.c.diagnostic().unresolvedRequest, true); assert.equal(f.c.diagnostic().closed, true);
    denied(f.c, () => f.c.observeResponse(f.token, response()));
  }
  {const f = pending(); denied(f.c, () => f.c.fail()); assert.throws(() => f.c.close());
    assert.equal(f.c.diagnostic().unresolvedRequest, true); assert.ok(f.c.diagnostic().failures.includes('CALLER_REPORTED_FAILURE'));}
  {const c = contract(); assert.throws(() => c.close()); assert.equal(c.diagnostic().unresolvedRequest, false);}
});
