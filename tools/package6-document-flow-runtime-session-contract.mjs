// INERT SOURCE/MODEL CONTRACT ONLY. No SDK imports, observers, ports or IO.
// Retained Storage 8.4.0: File#createResumableUpload -> createURI ->
// Upload.makeRequest -> authClient.request. NOT the old simple-upload seam.
// The future native observer must independently capture the exact invocation,
// full request and response headers before making these explicit projections.
// Caller-supplied snapshots/tokens do not prove native association or ownership.
import {createHash} from 'node:crypto';
import {types} from 'node:util';

export const DOCUMENT_SESSION_SOURCE = Object.freeze({
  bundleSha256: '0f693bde6dd61798b7601f6fc99396de0a94695793ade0282f43c94c294930d7',
  fileSha256: '5afe966ccbb32534b2251d4afb1f698313630ec10f32122c4cef227c1876543b',
  resumableSha256: '676a6e138307a0e150848f67d4e2102f3ef98c93991e5690a71dd9903d52e60d',
  utilitySha256: '9d0a967f1676731e0b3d1b9c0affb2307256b3aac1f206d8e2cc846b30e5bc94'
});
const FLAGS = Object.freeze({executionReady: false, nativeQualified: false, ownershipCredit: false, cleanupReady: false});
const MISSING = Object.freeze([
  'NATIVE_OBSERVER_IDENTITY_AND_REQUEST_RESPONSE_CAPTURE',
  'NATIVE_STATUS_AND_HEADER_CLASS_QUALIFICATION',
  'NATIVE_ENDPOINT_AND_DATABASE_ISOLATION',
  'JOURNAL_BEFORE_DISPATCH_ASSOCIATION',
  'TRANSPORT_REDIRECT_AUTH_REFRESH_AND_RETRY_CONTROL',
  'NATIVE_CALLBACK_PROCESS_AND_TRANSPORT_CLOSURE',
  'OBJECT_BYTES_GENERATION_METAGENERATION_AND_OWNERSHIP'
]);
const deny = () => {throw Error('P6_DOCUMENT_SESSION_CONTRACT_DENIED');};
const hash = value => createHash('sha256').update(value).digest('hex');
function record(value, keys) {
  if (!value || typeof value !== 'object' || types.isProxy(value)
    || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) return deny();
  const actual = Reflect.ownKeys(value);
  if (actual.length !== keys.length || actual.some(key => typeof key !== 'string' || !keys.includes(key))) return deny();
  return Object.freeze(Object.fromEntries(keys.map(key => {
    const d = Object.getOwnPropertyDescriptor(value, key);
    if (!d?.enumerable || !Object.hasOwn(d, 'value')) return deny();
    return [key, d.value];
  })));
}
function oneElement(value) {
  if (!Array.isArray(value) || types.isProxy(value) || Object.getPrototypeOf(value) !== Array.prototype) return deny();
  const length = Object.getOwnPropertyDescriptor(value, 'length');
  if (length?.value !== 1 || Reflect.ownKeys(value).length !== 2) return deny();
  const item = Object.getOwnPropertyDescriptor(value, '0');
  if (!item?.enumerable || !Object.hasOwn(item, 'value')) return deny();
  return item.value;
}
function text(value, maximum) {
  if (typeof value !== 'string' || !value.length || value.length > maximum || /[^\x20-\x7e]/.test(value)) return deny();
  return value;
}
function sessionDigest(value) {
  text(value, 8192);
  // No whitespace/backslash normalization; no userinfo, fragment or controls.
  if (!value.startsWith('https://') || /[\s\\#]/.test(value) || value.slice(8).split(/[/?]/, 1)[0].includes('@')) return deny();
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.username || url.password || !url.hostname || url.hash) return deny();
  // A safe-shaped URI is NOT an admitted endpoint. Never dispatch this value.
  // Hash the exact input bytes, not URL.toString(), which can normalize them.
  return hash(value);
}
function prepare(input) {
  const row = record(input, ['source', 'owner', 'sourceBucket', 'authorizationId']);
  const source = record(row.source, Object.keys(DOCUMENT_SESSION_SOURCE));
  for (const key of Object.keys(DOCUMENT_SESSION_SOURCE)) if (source[key] !== DOCUMENT_SESSION_SOURCE[key]) return deny();
  if (typeof row.owner !== 'string' || /[\r\n]/.test(row.owner) || !/^p6document-[a-f0-9]{32}$/.test(row.owner)
    || typeof row.sourceBucket !== 'string' || /[\r\n]/.test(row.sourceBucket) || !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(row.sourceBucket)
    || typeof row.authorizationId !== 'string' || /[\r\n]/.test(row.authorizationId) || !/^[A-Za-z0-9_-]{1,180}$/.test(row.authorizationId)) return deny();
  return Object.freeze({bucket: row.sourceBucket, grant: row.authorizationId,
    path: `quarantine/newHireIntakes/${row.owner}/payrollIdUploads/${row.authorizationId}.pdf`});
}
function requestSnapshot(input, expected) {
  const row = record(input, ['method', 'url', 'params', 'data', 'headers']);
  const params = record(row.params, ['name', 'uploadType', 'ifGenerationMatch']);
  const data = record(row.data, ['cacheControl', 'contentDisposition', 'metadata']);
  const tags = record(data.metadata, ['palUploadAuthorization', 'palSecurityStatus']);
  const headers = record(row.headers, ['X-Upload-Content-Type', 'Origin', 'User-Agent', 'x-goog-api-client', 'x-goog-gcs-idempotency-token']);
  if (row.method !== 'POST' || row.url !== `https://storage.googleapis.com/upload/storage/v1/b/${expected.bucket}/o`
    || params.name !== expected.path || params.uploadType !== 'resumable' || !Object.is(params.ifGenerationMatch, 0)
    || data.cacheControl !== 'private, no-store, max-age=0'
    || data.contentDisposition !== 'attachment; filename="synthetic-document.pdf"'
    || tags.palUploadAuthorization !== expected.grant || tags.palSecurityStatus !== 'quarantine'
    || headers['X-Upload-Content-Type'] !== 'application/pdf' || headers.Origin !== '*') return deny();
  text(headers['User-Agent'], 256); text(headers['x-goog-api-client'], 512);
  const invocation = text(headers['x-goog-gcs-idempotency-token'], 36);
  if (!/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(invocation)) return deny();
  // Source-derived decoration association, not proof of SDK construction.
  const api = headers['x-goog-api-client'].split(' ');
  if (!api.includes('gccl/8.4.0-cjs') || api.filter(part => part.startsWith('gccl-invocation-id/')).length !== 1
    || !api.includes('gccl-invocation-id/' + invocation)) return deny();
  // All leaves now validated primitives, every nested container copied/frozen.
  // Do not retain caller containers, headers or raw request after this call.
  return Object.freeze({method: row.method, url: row.url, params,
    data: Object.freeze({...data, metadata: tags}), headers});
}

export function createDocumentFlowSessionContract(input) {
  let expected;
  try {expected = prepare(input);} catch {return deny();}
  let phase = 'NEW', unsafe = false, busy = false, closed = false;
  let requestToken = null, responseToken = null, requestSha256 = null, responseSha256 = null, uriSha256 = null;
  const failures = [];
  function poison(code) {unsafe = true; if (!failures.includes(code)) failures.push(code); return deny();}
  function operate(wanted, action) {
    if (closed) return poison('LATE_OBSERVATION');
    if (unsafe || busy || phase !== wanted) return poison('ORDER_OR_REENTRY');
    busy = true;
    try {const result = action(); if (unsafe || closed) return poison('REENTRY'); return result;}
    catch {return poison('INVALID_OBSERVATION');}
    finally {busy = false;}
  }
  const api = {
    observeRequest(input) {
      return operate('NEW', () => {
        requestSha256 = hash(JSON.stringify(requestSnapshot(input, expected)));
        requestToken = Object.freeze(Object.create(null)); phase = 'REQUEST_OBSERVED'; return requestToken;
      });
    },
    observeResponse(token, input) {
      return operate('REQUEST_OBSERVED', () => {
        if (token !== requestToken) return poison('REQUEST_TOKEN');
        const row = record(input, ['status', 'locationHeaders']);
        // 200 ONLY is an explicit synthetic fixture expectation. The retained
        // SDK accepts 2xx/308; that does not qualify any actual service response.
        if (row.status !== 200) return poison('SYNTHETIC_STATUS');
        // A future observer must preserve ALL Location occurrences, not filter
        // a duplicate away. This is not a raw native Headers-class validator.
        const header = record(oneElement(row.locationHeaders), ['name', 'value']);
        if (typeof header.name !== 'string' || header.name.toLowerCase() !== 'location') return poison('LOCATION_HEADER');
        uriSha256 = sessionDigest(header.value);
        responseSha256 = hash(JSON.stringify({requestSha256, status: row.status, uriSha256}));
        requestToken = null; responseToken = Object.freeze(Object.create(null));
        phase = 'RESPONSE_OBSERVED'; return responseToken;
      });
    },
    observeReturnedUri(token, value) {
      return operate('RESPONSE_OBSERVED', () => {
        if (token !== responseToken) return poison('RESPONSE_TOKEN');
        if (sessionDigest(value) !== uriSha256) return poison('RETURNED_URI_MISMATCH');
        responseToken = null; phase = 'MODEL_BOUND';
        return Object.freeze({requestSha256, responseSha256, uriSha256, modelAssociationMatched: true, ...FLAGS});
      });
    },
    fail() {return poison('CALLER_REPORTED_FAILURE');},
    close() {
      if (closed) return;
      closed = true; requestToken = null; responseToken = null;
      // Model lifecycle only: no resource exists here to close/cancel/delete.
      if (busy || phase !== 'MODEL_BOUND' || unsafe) return poison('INCOMPLETE_MODEL_CLOSE');
    },
    diagnostic() {
      return Object.freeze({phase, closed, unsafe, busy,
        unresolvedRequest: ['REQUEST_OBSERVED', 'RESPONSE_OBSERVED'].includes(phase),
        modelAssociationMatched: phase === 'MODEL_BOUND' && !unsafe,
        requestSha256, responseSha256, uriSha256,
        failures: Object.freeze([...failures]), missing: MISSING, ...FLAGS});
    }
  };
  return Object.freeze(api);
}
