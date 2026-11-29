'use strict';

const { canonicalEmail, normalizeAccessFacts, decideLinkedIdentityAccess } = require('./employee-link-policy');
const { projectUnlockedLinkedIdentity } = require('./linked-identity-pair-projection');
const forms = require('./linked-field-form-catalog.json').forms;
const UID = /^[A-Za-z0-9:_-]{1,128}(?![\s\S])/;
const PROJECT = /^[A-Za-z0-9_-]{1,128}(?![\s\S])/;

function requireValue(ok) { if (!ok) throw new Error('LINKED_FIELD_FACTS_DENIED'); }
function record(value) {
  requireValue(value && typeof value === 'object' && !Array.isArray(value)
    && [Object.prototype, null].includes(Object.getPrototypeOf(value)));
  return value;
}
function own(value, key) {
  requireValue(value && typeof value === 'object');
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  requireValue(descriptor?.enumerable === true && Object.hasOwn(descriptor, 'value'));
  return descriptor.value;
}
function exact(value, keys) {
  record(value); const ownKeys = Reflect.ownKeys(value);
  requireValue(ownKeys.length === keys.length && ownKeys.every(key => keys.includes(key)));
  return Object.fromEntries(keys.map(key => [key, own(value, key)]));
}
function id(value, pattern = UID) { return typeof value === 'string' && pattern.test(value); }
function count(value) { requireValue(Number.isInteger(value) && value >= 0 && value <= 2); return value; }

// Unwired port binding, NOT an Admin SDK implementation. tx must be the actual
// current Firestore transaction; countMatches must issue transaction queries
// capped at2. Supply separately reviewed snapshot and project-normalization
// providers. There is no legacy/default active-project interpretation or writer.
function createLinkedFieldFactsReader({ tx, authApi, snapshotAuth, snapshotEmployee, normalizeProject } = {}) {
  return async selector => {
    try {
      requireValue(tx && typeof tx.get === 'function' && typeof tx.countMatches === 'function'
        && authApi && typeof authApi.getUser === 'function' && typeof snapshotAuth === 'function'
        && typeof snapshotEmployee === 'function' && typeof normalizeProject === 'function');
      const request = exact(selector, ['actorUid', 'projectId', 'formType']);
      requireValue(id(request.actorUid) && id(request.projectId, PROJECT)
        && typeof request.formType === 'string' && Object.hasOwn(forms, request.formType));
      const [auth, profile, storedLink, storedProject] = await Promise.all([
        authApi.getUser(request.actorUid), tx.get('users/'+request.actorUid),
        tx.get('employeeIdentityLinks/'+request.actorUid), tx.get('projects/'+request.projectId)
      ]);
      requireValue(auth && typeof auth === 'object' && !Array.isArray(auth));
      record(profile); record(storedLink); record(storedProject);
      const authFacts = { uid: own(auth, 'uid'), email: own(auth, 'email'),
        emailVerified: own(auth, 'emailVerified'), disabled: own(auth, 'disabled') };
      requireValue(authFacts.uid === request.actorUid && authFacts.emailVerified === true && authFacts.disabled === false);
      const email = canonicalEmail(authFacts.email);
      const profileFacts = { uid: own(profile, 'uid'), email: own(profile, 'email'),
        accountState: own(profile, 'accountState'), disabled: own(profile, 'disabled') };
      requireValue(profileFacts.uid === request.actorUid && canonicalEmail(profileFacts.email) === email
        && profileFacts.accountState === 'active' && profileFacts.disabled === false);
      if (Object.hasOwn(profile, 'status')) requireValue(own(profile, 'status') === 'active');
      const employeeId = own(storedLink, 'employeeId'), intakeId = own(storedLink, 'intakeId');
      requireValue(id(employeeId) && (intakeId === '' || id(intakeId)));
      const [claim, employee, intake] = await Promise.all([
        tx.get('employeeIdentityClaims/'+employeeId), tx.get('employees/'+employeeId),
        intakeId === '' ? null : tx.get('newHireIntakes/'+intakeId)
      ]);
      const projected = projectUnlockedLinkedIdentity({ actorUid: request.actorUid,
        linkDocumentId: request.actorUid, claimDocumentId: employeeId, link: storedLink, claim });
      requireValue(projected.allowed === true);
      record(employee); if (intakeId !== '') record(intake);
      requireValue(own(employee, 'id') === employeeId && own(employee, 'emailCanonical') === email);
      if (intakeId !== '') requireValue(own(intake, 'id') === intakeId && own(intake, 'emailCanonical') === email);
      requireValue(snapshotAuth(auth) === projected.link.authSnapshotHash);
      const employeeHash = snapshotEmployee(employee);
      requireValue(employeeHash === projected.link.employeeSnapshotHash);
      const [employees, intakes, uidLinks, employeeLinks] = await Promise.all([
        tx.countMatches('employees', 'emailCanonical', email, 2),
        intakeId === '' ? 0 : tx.countMatches('newHireIntakes', 'emailCanonical', email, 2),
        tx.countMatches('employeeIdentityLinks', 'authUid', request.actorUid, 2),
        tx.countMatches('employeeIdentityLinks', 'employeeId', employeeId, 2)
      ]);
      requireValue(count(employees) === 1 && count(intakes) === (intakeId === '' ? 0 : 1)
        && count(uidLinks) === 1 && count(employeeLinks) === 1);
      // Field-count queries are deliberately conservative: even an additional
      // revoked legacy record denies; do not silently call it compatible.
      const identityFacts = normalizeAccessFacts({ auth: authFacts, profile: profileFacts, link: projected.link,
        employee: { id: employeeId, snapshotHash: employeeHash, matchCount: employees, intakeMatchCount: intakes },
        uniqueness: { known: true, activeLinksForAuth: uidLinks, activeLinksForEmployee: employeeLinks },
        expectedVersion: projected.link.version });
      requireValue(decideLinkedIdentityAccess(identityFacts).allowed === true);
      // Freeze the projected policy facts, not caller-owned Firestore objects.
      for (const value of Object.values(identityFacts)) if (value && typeof value === 'object') Object.freeze(value);
      Object.freeze(identityFacts);
      const project = exact(normalizeProject(storedProject, request.projectId), ['id', 'active', 'memberUids', 'foremanUids']);
      requireValue(project.id === request.projectId && project.active === true);
      for (const key of ['memberUids', 'foremanUids']) {
        const values = project[key];
        requireValue(Array.isArray(values) && Object.getPrototypeOf(values) === Array.prototype && values.length <= 500
          && Reflect.ownKeys(values).length === values.length+1);
        project[key] = Object.freeze(Array.from({ length: values.length }, (_, index) => own(values, String(index))));
        requireValue(project[key].every(value => id(value)) && new Set(project[key]).size === project[key].length);
      }
      return Object.freeze({ request: Object.freeze({ projectId: request.projectId,
        action: 'employee-field-form-create', formKey: request.formType }), identityFacts, project: Object.freeze(project) });
    } catch { throw new Error('LINKED_FIELD_FACTS_DENIED'); }
  };
}

module.exports = { createLinkedFieldFactsReader };
