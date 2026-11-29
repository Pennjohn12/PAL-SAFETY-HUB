'use strict';

const ACTION_METHODS = Object.freeze({ createPending: 'create-pending', approve: 'approve', revoke: 'revoke', relink: 'relink' });
const ALLOWED_INPUT_KEYS = Object.freeze(['targetAuthUid', 'employeeId', 'intakeId', 'reason', 'correlationId', 'idempotencyKey']);

function bounded(value, label, min, max, pattern) {
  if (typeof value !== 'string') throw serviceError('invalid-argument', `${label} is invalid.`);
  const clean = value.trim();
  if (clean.length < min || clean.length > max || (pattern && !pattern.test(clean))) {
    throw serviceError('invalid-argument', `${label} is invalid.`);
  }
  return clean;
}
function serviceError(code, message) { const error = new Error(message); error.code = code; return error; }
function exactInput(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)
      || Object.keys(raw).some(key => !ALLOWED_INPUT_KEYS.includes(key))) {
    throw serviceError('invalid-argument', 'Unsupported employee-link input.');
  }
  return { targetAuthUid: bounded(raw.targetAuthUid, 'Target', 1, 128, /^[A-Za-z0-9:_-]+$/),
    employeeId: bounded(raw.employeeId, 'Employee', 1, 128, /^[A-Za-z0-9:_-]+$/),
    intakeId: raw.intakeId == null || raw.intakeId === '' ? ''
      : bounded(raw.intakeId, 'Intake', 1, 128, /^[A-Za-z0-9:_-]+$/),
    reason: bounded(raw.reason, 'Reason', 5, 500, /^[\x20-\x7E]+$/),
    correlationId: bounded(raw.correlationId, 'Correlation', 12, 120, /^[A-Za-z0-9:_-]+$/),
    idempotencyKey: bounded(raw.idempotencyKey, 'Idempotency', 12, 120, /^[A-Za-z0-9:_-]+$/) };
}
function actorUid(context) {
  const uid = context?.auth?.uid;
  if (typeof uid !== 'string' || !/^[A-Za-z0-9:_-]{1,128}$/.test(uid)) throw serviceError('unauthenticated', 'Authentication required.');
  return uid;
}
function mapError(error) {
  if (error?.code && ['unauthenticated', 'invalid-argument'].includes(error.code)) return error;
  const text = String(error?.message || '');
  if (/ACTOR|SELF_APPROVAL|AUTHORITY/.test(text)) return serviceError('permission-denied', 'Employee-link action denied.');
  if (/LOCK|CLAIM|IDEMPOTENCY|CONFLICT/.test(text)) return serviceError('already-exists', 'Employee-link operation conflicts with existing state.');
  if (/STALE|VERSION|MISMATCH|EVIDENCE|PRECONDITION|NOT_FOUND/.test(text)) return serviceError('failed-precondition', 'Employee-link state changed or is not eligible.');
  return serviceError('internal', 'Employee-link operation failed.');
}

function createEmployeeLinkService({ adapter, stateReader }) {
  if (!adapter || typeof adapter.prepare !== 'function' || typeof adapter.finish !== 'function'
      || !stateReader || typeof stateReader.readLink !== 'function'
      || typeof stateReader.readOperation !== 'function') throw new Error('Employee-link service dependencies are required.');
  async function execute(action, context, raw) {
    try {
      const actor = actorUid(context); const input = exactInput(raw);
      if (actor === input.targetAuthUid) throw new Error('SELF_APPROVAL_DENIED');
      const current = await stateReader.readLink(input.targetAuthUid);
      const currentVersion = current ? Number(current.version) : 0;
      const request = { actor: { uid: actor }, target: { authUid: input.targetAuthUid,
        authEmailCanonical: '', employeeId: input.employeeId, intakeId: input.intakeId,
        authSnapshotHash: '', employeeSnapshotHash: '' }, action, current: null,
      expectedCurrentVersion: currentVersion, nextVersion: currentVersion + 1, uniquenessKnown: true,
      activeLinksForAuth: action === 'revoke' ? 1 : 0, activeLinksForEmployee: action === 'revoke' ? 1 : 0,
      reason: input.reason, correlationId: input.correlationId, idempotencyKey: input.idempotencyKey };
      const prepared = await adapter.prepare(request);
      const result = await adapter.finish(prepared.operationId);
      return Object.freeze({ status: 'completed', code: result.code, state: result.state, version: result.version });
    } catch (error) { throw mapError(error); }
  }
  const service = {};
  for (const [method, action] of Object.entries(ACTION_METHODS)) service[method] = (context, input) => execute(action, context, input);
  service.resumeStatus = async (context, raw) => {
    try {
      const actor = actorUid(context);
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw serviceError('invalid-argument', 'Unsupported employee-link input.');
      const action = bounded(raw.action, 'Action', 5, 20, /^(create-pending|approve|revoke|relink)$/);
      const input = exactInput(Object.fromEntries(Object.entries(raw).filter(([key]) => key !== 'action')));
      const operation = await stateReader.readOperation(actor, input.idempotencyKey);
      const stored = operation?.normalizedRequest;
      if (!operation || operation.actorUid !== actor || operation.action !== action
          || operation.targetUid !== input.targetAuthUid || operation.employeeId !== input.employeeId
          || stored?.target?.intakeId !== input.intakeId || operation.reason !== input.reason
          || operation.correlationId !== input.correlationId || stored?.idempotencyKey !== input.idempotencyKey) {
        throw new Error('IDEMPOTENCY_REQUEST_MISMATCH');
      }
      const prepared = await adapter.prepare(stored);
      const result = await adapter.finish(prepared.operationId);
      return Object.freeze({ status: 'completed', code: result.code, state: result.state, version: result.version });
    } catch (error) { throw mapError(error); }
  };
  return Object.freeze(service);
}

module.exports = { ACTION_METHODS, createEmployeeLinkService };
