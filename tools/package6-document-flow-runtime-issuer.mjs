// Inactive issuer admission and response binding. No SDK/client/IO on import.
// This foundation never grants native ownership or exposes a cleanup action.
import {requireDocumentFlowPlan, documentFlowDeny, exactDocumentFlowRecord, documentFlowGrantPaths, documentFlowHash} from './package6-document-flow-runtime-plan.mjs';
export function createDocumentFlowIssuerScope({plan, journal, Timestamp}) {
  requireDocumentFlowPlan(plan);
  if (!journal || typeof journal.before !== 'function' || typeof journal.after !== 'function' || typeof Timestamp !== 'function') return documentFlowDeny();
  let phase = 'NEW', unsafe = false, busy = false, closed = false, closing = false, closeRequested = false, primaryPhase = null, grantId, paths, token, seedDigest, requestDigest, sessionDigest, issuedDigest;
  const versions = new Map(), failures = [], closureFailures = [];
  const fail = code => {unsafe = true; primaryPhase ??= phase; if (!failures.includes(code)) failures.push(code); return documentFlowDeny();};
  function current(expected) {const state = journal.diagnostic(); if (closed || unsafe || busy || (expected && phase !== expected) || state.unsafe || state.closed) return fail('ORDER_OR_HEALTH');}
  function time(value) {
    if (!value || Object.getPrototypeOf(value) !== Timestamp.prototype) return fail('TIMESTAMP_TYPE');
    for (const key of Reflect.ownKeys(value)) if (!Object.hasOwn(Object.getOwnPropertyDescriptor(value, key), 'value')) return fail('TIMESTAMP_ACCESSOR');
    const seconds = value.seconds, nanoseconds = value.nanoseconds;
    if (!Number.isSafeInteger(seconds) || seconds < 0 || !Number.isInteger(nanoseconds) || nanoseconds < 0 || nanoseconds >= 1000000000) return fail('TIMESTAMP_VALUE');
    return Object.freeze({seconds, nanoseconds});
  }
  function hash(value) {return documentFlowHash(JSON.stringify(value));}
  const digest = value => typeof value === 'string' && value.length === 64 && /^[a-f0-9]{64}$/.test(value);
  function finishClose() {
    if (closed) return;
    if (closing) {unsafe = true; if (!closureFailures.includes('CLOSE_REENTRY')) closureFailures.push('CLOSE_REENTRY'); return;}
    closing = true;
    try {journal.close();} catch {unsafe = true; closureFailures.push('JOURNAL_CLOSE');}
    finally {closing = false; closed = true;}
  }
  function persistBefore(kind, writtenPaths, digest) {
    busy = true; try {const value = journal.before({kind, paths: writtenPaths, requestSha256: digest}); if (unsafe) return fail('REENTRY'); return value;}
    catch {return fail('JOURNAL_BEFORE');} finally {busy = false; if (closeRequested) finishClose();}
  }
  function persistAfter(value, digest) {
    busy = true; try {journal.after(value, digest); if (unsafe) return fail('REENTRY');}
    catch {return fail('JOURNAL_AFTER');} finally {busy = false; if (closeRequested) finishClose();}
  }
  const api = {
    beginSeed(dataSha256) {
      current('NEW'); if (!digest(dataSha256)) return fail('DIGEST'); seedDigest = dataSha256;
      token = persistBefore('INTAKE_CREATE', [plan.intakePath], dataSha256); phase = 'SEED_PENDING';
    },
    seedCommitted(input) {
      current('SEED_PENDING'); const {path, created, updateTime, requestSha256, responseSha256} = exactDocumentFlowRecord(input, ['path', 'created', 'updateTime', 'requestSha256', 'responseSha256']);
      if (path !== plan.intakePath || created !== true || requestSha256 !== seedDigest || !digest(responseSha256)) return fail('SEED_RECEIPT');
      const version = time(updateTime); persistAfter(token, responseSha256); versions.set(path, version); phase = 'SEEDED';
    },
    allocateGrant(id) {
      current('SEEDED'); paths = documentFlowGrantPaths(plan, id); grantId = id; phase = 'GRANT_ALLOCATED'; return paths;
    },
    beginGrantCommit(input) {
      current('GRANT_ALLOCATED'); const {grantAbsent, requestSha256} = exactDocumentFlowRecord(input, ['grantAbsent', 'requestSha256']);
      if (grantAbsent !== true || !digest(requestSha256)) return fail('GRANT_NOT_ABSENT');
      requestDigest = requestSha256; token = persistBefore('ISSUER_COMMIT', [paths.grantPath, plan.intakePath], requestSha256); phase = 'GRANT_PENDING';
    },
    grantCommitted(input) {
      current('GRANT_PENDING');
      const {requestSha256, responseSha256, grantCreated, grantUpdateTime, intakeUpdateTime, commitTime} = exactDocumentFlowRecord(input,
        ['requestSha256', 'responseSha256', 'grantCreated', 'grantUpdateTime', 'intakeUpdateTime', 'commitTime']);
      if (requestSha256 !== requestDigest || grantCreated !== true || !digest(responseSha256)) return fail('COMMIT_ASSOCIATION');
      const grant = time(grantUpdateTime), intake = time(intakeUpdateTime), commit = time(commitTime), prior = versions.get(plan.intakePath);
      const compare = (a, b) => a.seconds === b.seconds ? a.nanoseconds - b.nanoseconds : a.seconds - b.seconds;
      // Grant creation follows the seed. Reject a clearly older version; do
      // not invent equality with commitTime or cross-document timestamp order.
      if (compare(grant, prior) < 0 || compare(intake, prior) <= 0 || compare(grant, commit) > 0 || compare(intake, commit) > 0) return fail('COMMIT_VERSION');
      persistAfter(token, responseSha256); versions.set(paths.grantPath, grant); versions.set(plan.intakePath, intake); phase = 'GRANT_COMMITTED';
    },
    beginSession(input) {
      current('GRANT_COMMITTED'); const {bucket, path, spec} = exactDocumentFlowRecord(input, ['bucket', 'path', 'spec']);
      const request = exactDocumentFlowRecord(spec, ['metadata', 'origin', 'preconditionOpts']);
      const preconditions = exactDocumentFlowRecord(request.preconditionOpts, ['ifGenerationMatch']);
      const metadata = exactDocumentFlowRecord(request.metadata, ['contentType', 'cacheControl', 'contentDisposition', 'metadata']);
      const tags = exactDocumentFlowRecord(metadata.metadata, ['palUploadAuthorization', 'palSecurityStatus']);
      if (bucket !== plan.sourceBucket || path !== paths.sourcePath || request.origin !== '*' || preconditions.ifGenerationMatch !== 0
        || metadata.contentType !== plan.file.contentType || metadata.cacheControl !== 'private, no-store, max-age=0'
        || metadata.contentDisposition !== 'attachment; filename="' + plan.file.name + '"'
        || tags.palUploadAuthorization !== grantId || tags.palSecurityStatus !== 'quarantine') return fail('SESSION_SCOPE');
      token = persistBefore('ISSUER_SESSION', [path], hash(spec)); phase = 'SESSION_PENDING';
    },
    sessionReturned(url) {
      current('SESSION_PENDING'); if (typeof url !== 'string' || url.length > 8192 || /[\r\n\0]/.test(url)) return fail('SESSION_URL');
      let parsed; try {parsed = new URL(url);} catch {return fail('SESSION_URL');}
      if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.hash) return fail('SESSION_URL');
      sessionDigest = hash(url); persistAfter(token, sessionDigest); phase = 'SESSION_RETURNED';
    },
    bindIssuedResponse(response, actualGrant) {
      current('SESSION_RETURNED'); const row = exactDocumentFlowRecord(response, ['authorizationId', 'grantToken', 'uploadUrl', 'expiresAt', 'path', 'contentType', 'size']);
      if (!actualGrant || Object.getPrototypeOf(actualGrant) !== Object.prototype) return fail('GRANT_SHAPE');
      for (const key of Reflect.ownKeys(actualGrant)) if (!Object.hasOwn(Object.getOwnPropertyDescriptor(actualGrant, key), 'value')) return fail('GRANT_ACCESSOR');
      time(actualGrant.expiresAt);
      if (row.authorizationId !== grantId || row.path !== paths.sourcePath || row.contentType !== plan.file.contentType
        || row.size !== plan.file.size || typeof row.grantToken !== 'string' || row.grantToken.length !== 43 || !/^[A-Za-z0-9_-]{43}$/.test(row.grantToken)
        || hash(row.uploadUrl) !== sessionDigest || !actualGrant || actualGrant.version !== 2 || actualGrant.intakeId !== plan.intakeId
        || actualGrant.path !== row.path || actualGrant.state !== 'issued' || actualGrant.usedAt !== null || actualGrant.size !== row.size
        || actualGrant.contentType !== row.contentType || actualGrant.name !== plan.file.name || actualGrant.label !== plan.file.label
        || actualGrant.folder !== 'payrollIdUploads' || actualGrant.securityStatus !== 'quarantine'
        || actualGrant.grantTokenHash !== documentFlowHash(row.grantToken)
        || actualGrant.expiresAt?.toDate?.().toISOString() !== row.expiresAt) return fail('ISSUED_RESPONSE');
      time(actualGrant.expiresAt); issuedDigest = hash(row); phase = 'ISSUED';
      return Object.freeze({authorizationId: grantId, ...paths, issuedResponseSha256: issuedDigest, ownershipCredit: false, executionReady: false});
    },
    fail() {return fail('PRIMARY_OPERATION');},
    close() {
      if (closed) return; closeRequested = true;
      if (busy || closing) {unsafe = true; closureFailures.push(busy ? 'BUSY_CLOSE' : 'CLOSE_REENTRY'); return documentFlowDeny();}
      finishClose(); if (closureFailures.length) return documentFlowDeny();
    },
    diagnostic() {return Object.freeze({phase, unsafe, busy, closed, primaryPhase, closureFailures: Object.freeze([...closureFailures]), paths: paths ?? null, versions: Object.freeze([...versions].map(([path, version]) => Object.freeze({path, version}))),
      failures: Object.freeze([...failures]), executionReady: false, ownershipCredit: false, cleanupReady: false,
      missing: plan.missing});}
  };
  return Object.freeze(Object.fromEntries(Object.entries(api).map(([name, method]) => [name,
    ['diagnostic', 'close'].includes(name) ? method : (...args) => {try {return method(...args);} catch {return fail('SCHEMA_OR_OPERATION');}}])));
}
