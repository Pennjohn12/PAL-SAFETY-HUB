'use strict';

function bounded(value, max = 180) { return String(value ?? '').trim().slice(0, max); }

function normalizedIdentity(value = {}) {
  const identity = { path: bounded(value.path, 1024), generation: bounded(value.generation, 80),
    size: Number(value.size), contentType: bounded(value.contentType, 120).toLowerCase(), sha256: bounded(value.sha256, 64).toLowerCase() };
  if (!identity.path.startsWith('quarantine/newHireIntakes/') || !/^\d+$/.test(identity.generation)
      || !Number.isSafeInteger(identity.size) || identity.size <= 0 || !/^[a-f0-9]{64}$/.test(identity.sha256)
      || !/^(application\/pdf|image\/(jpeg|png|webp|heic|heif))$/.test(identity.contentType)) {
    throw new Error('synthetic-retry-identity-rejected');
  }
  return Object.freeze(identity);
}

function requireSyntheticAuthorization({ authorizationId, authorization = {}, allowedStates = ['scan-queue-failed'] } = {}) {
  const intakeId = bounded(authorization.intakeId);
  let identity;
  try { identity = normalizedIdentity(authorization.objectIdentity); } catch (_) { throw new Error('synthetic-retry-authorization-rejected'); }
  const exactId = bounded(authorizationId);
  const expectedPrefix = `quarantine/newHireIntakes/${intakeId}/certUploads/${exactId}.`;
  const extension = identity.path.startsWith(expectedPrefix) ? identity.path.slice(expectedPrefix.length) : '';
  const extensionTypes = new Map([['pdf','application/pdf'],['jpg','image/jpeg'],['jpeg','image/jpeg'],['png','image/png'],
    ['webp','image/webp'],['heic','image/heic'],['heif','image/heif']]);
  if (!/^[A-Za-z0-9_-]{8,180}$/.test(exactId)
      || !/^PAL-SYNTHETIC-P6-PROD-RETRY-[A-Za-z0-9_-]{8,80}$/.test(intakeId)
      || authorization.palSyntheticPackage6Retry !== true || !allowedStates.includes(authorization.state)
      || authorization.folder !== 'certUploads' || bounded(authorization.path, 1024) !== identity.path
      || extensionTypes.get(extension) !== identity.contentType
      || !Number.isSafeInteger(Number(authorization.size)) || Number(authorization.size) !== identity.size
      || !authorization.contentType || bounded(authorization.contentType, 120).toLowerCase() !== identity.contentType) {
    throw new Error('synthetic-retry-authorization-rejected');
  }
  return Object.freeze({ authorizationId: exactId, intakeId, folder: 'certUploads', path: identity.path, identity });
}

function requireMatchingSyntheticAuthorization({ authorizationId, authorization, expected } = {}) {
  const fresh = requireSyntheticAuthorization({ authorizationId, authorization });
  if (!expected || JSON.stringify(fresh) !== JSON.stringify(expected)) throw new Error('synthetic-retry-target-changed');
  return fresh;
}

function requireSyntheticRetryTarget({ authorizationId, authorization = {}, intake = {} } = {}) {
  const expected = requireSyntheticAuthorization({ authorizationId, authorization });
  const files = Array.isArray(intake.certFiles) ? intake.certFiles : [];
  const matching = files.filter(item => item?.path === authorization.path);
  const record = matching[0];
  let recordIdentity;
  try { recordIdentity = normalizedIdentity(record?.objectIdentity); } catch (_) { throw new Error('synthetic-retry-target-rejected'); }
  if (intake.palSyntheticPackage6Retry !== true || matching.length !== 1
      || !record || record.palSyntheticPackage6Retry !== true || record.malwareScanStatus !== 'pending'
      || bounded(record.path, 1024) !== expected.identity.path || Number(record.size) !== expected.identity.size
      || bounded(record.contentType, 120).toLowerCase() !== expected.identity.contentType
      || JSON.stringify(recordIdentity) !== JSON.stringify(expected.identity)) {
    throw new Error('synthetic-retry-target-rejected');
  }
  return expected;
}

function requireSyntheticTerminalTarget({ authorizationId, authorization = {}, intake = {} } = {}) {
  const expected = requireSyntheticAuthorization({ authorizationId, authorization, allowedStates: ['scan-clean'] });
  const matching = (Array.isArray(intake.certFiles) ? intake.certFiles : []).filter(item => item?.path === authorization.path);
  const record = matching[0];
  let recordIdentity;
  try { recordIdentity = normalizedIdentity(record?.objectIdentity); } catch (_) { throw new Error('synthetic-retry-terminal-rejected'); }
  if (intake.palSyntheticPackage6Retry !== true || matching.length !== 1 || record.palSyntheticPackage6Retry !== true
      || record.malwareScanStatus !== 'clean' || record.securityStatus !== 'verified-clean' || record.downloadable !== false
      || Number(record.size) !== expected.identity.size || bounded(record.contentType, 120).toLowerCase() !== expected.identity.contentType
      || JSON.stringify(recordIdentity) !== JSON.stringify(expected.identity)) throw new Error('synthetic-retry-terminal-rejected');
  return expected;
}

async function runInitialScanRetry({ mode = 'disabled', authorizationId = '', getAuthorization, getIntake, queue, execute } = {}) {
  if (mode === 'disabled') return { mode: 'disabled', inspected: 0, queued: 0 };
  if (mode === 'synthetic-exact') {
    if (typeof getAuthorization !== 'function' || typeof getIntake !== 'function' || typeof queue !== 'function') {
      throw new Error('synthetic-retry-dependency-required');
    }
    const exactId = bounded(authorizationId);
    if (!/^[A-Za-z0-9_-]{8,180}$/.test(exactId)) throw new Error('synthetic-retry-id-required');
    const authorization = await getAuthorization(exactId);
    const prechecked = requireSyntheticAuthorization({ authorizationId: exactId, authorization,
      allowedStates: ['scan-queue-failed', 'scan-clean'] });
    const intake = await getIntake(prechecked.intakeId);
    if (authorization.state === 'scan-clean') {
      requireSyntheticTerminalTarget({ authorizationId: exactId, authorization, intake });
      return { mode: 'synthetic-exact', inspected: 1, queued: 0, terminal: true };
    }
    const expected = requireSyntheticRetryTarget({ authorizationId: exactId, authorization, intake });
    await queue(exactId, expected);
    return { mode: 'synthetic-exact', inspected: 1, queued: 1 };
  }
  if (mode !== 'enforce' || typeof execute !== 'function') throw new Error('retry-mode-rejected');
  return execute();
}

module.exports = { requireMatchingSyntheticAuthorization, requireSyntheticAuthorization, requireSyntheticRetryTarget,
  requireSyntheticTerminalTarget, runInitialScanRetry };
