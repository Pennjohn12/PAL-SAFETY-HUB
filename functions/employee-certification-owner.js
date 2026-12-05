'use strict';

const { canonicalEmail, normalizeAccessFacts, decideLinkedIdentityAccess } = require('./employee-link-policy');
const { projectUnlockedLinkedIdentity } = require('./linked-identity-pair-projection');
const { snapshotLinkedFieldAuth, snapshotLinkedFieldEmployee } = require('./linked-field-snapshot-providers');
const ID = /^[A-Za-z0-9:_-]{1,128}(?![\s\S])/;
function requireValue(value) { if (!value) throw new Error('EMPLOYEE_CERTIFICATION_OWNER_DENIED'); }

// Server-only ownership reader, deliberately independent of project/form access.
// Caller supplies the actual Firestore transaction used for the pending record
// or approval write. actorUid must come from verified request auth (or, for
// Office review, the stored submission owner), never an employee ID in the body.
// No transaction, SDK initialization or network call occurs at module import.
function createEmployeeCertificationOwnerReader({ db, authApi }) {
  requireValue(db && typeof db.doc === 'function' && typeof db.collection === 'function'
    && authApi && typeof authApi.getUser === 'function');
  return async function readOwner(transaction, actorUid) {
    try {
      requireValue(transaction && typeof transaction.get === 'function'
        && typeof actorUid === 'string' && ID.test(actorUid));
      const get = async path => {
        const snapshot = await transaction.get(db.doc(path));
        requireValue(snapshot.exists === true);
        const value = snapshot.data();
        requireValue(value && typeof value === 'object' && !Array.isArray(value));
        return value;
      };
      const count = async (collection, field, value) => {
        const snapshot = await transaction.get(db.collection(collection).where(field, '==', value).limit(2));
        requireValue(Number.isInteger(snapshot.size) && snapshot.size >= 0 && snapshot.size <= 2);
        return snapshot.size;
      };
      const [auth, profile, link] = await Promise.all([
        authApi.getUser(actorUid), get(`users/${actorUid}`), get(`employeeIdentityLinks/${actorUid}`)
      ]);
      requireValue(auth.uid === actorUid && auth.emailVerified === true && auth.disabled === false);
      const email = canonicalEmail(auth.email);
      requireValue(profile.uid === actorUid && canonicalEmail(profile.email) === email
        && profile.accountState === 'active' && profile.disabled === false
        && (!Object.hasOwn(profile, 'status') || profile.status === 'active'));
      requireValue(typeof link.employeeId === 'string' && ID.test(link.employeeId)
        && (link.intakeId === '' || (typeof link.intakeId === 'string' && ID.test(link.intakeId))));
      const [claim, employee, intake] = await Promise.all([
        get(`employeeIdentityClaims/${link.employeeId}`), get(`employees/${link.employeeId}`),
        link.intakeId === '' ? null : get(`newHireIntakes/${link.intakeId}`)
      ]);
      const projected = projectUnlockedLinkedIdentity({ actorUid, linkDocumentId: actorUid,
        claimDocumentId: link.employeeId, link, claim });
      requireValue(projected.allowed === true && employee.id === link.employeeId
        && employee.emailCanonical === email && employee.archived !== true && employee.deleted !== true
        && String(employee.status || '').toLowerCase() !== 'archived');
      if (intake) requireValue(intake.id === link.intakeId && intake.emailCanonical === email);
      requireValue(snapshotLinkedFieldAuth(auth) === projected.link.authSnapshotHash);
      const employeeHash = snapshotLinkedFieldEmployee(employee);
      requireValue(employeeHash === projected.link.employeeSnapshotHash);
      const [employees, intakes, uidLinks, employeeLinks] = await Promise.all([
        count('employees', 'emailCanonical', email),
        link.intakeId === '' ? 0 : count('newHireIntakes', 'emailCanonical', email),
        count('employeeIdentityLinks', 'authUid', actorUid),
        count('employeeIdentityLinks', 'employeeId', link.employeeId)
      ]);
      const facts = normalizeAccessFacts({
        auth: { uid: auth.uid, email: auth.email, emailVerified: auth.emailVerified, disabled: auth.disabled },
        profile: { uid: profile.uid, email: profile.email, accountState: profile.accountState, disabled: profile.disabled },
        link: projected.link,
        employee: { id: employee.id, snapshotHash: employeeHash, matchCount: employees, intakeMatchCount: intakes },
        uniqueness: { known: true, activeLinksForAuth: uidLinks, activeLinksForEmployee: employeeLinks },
        expectedVersion: projected.link.version
      });
      requireValue(decideLinkedIdentityAccess(facts).allowed === true);
      // Returned records are server snapshots; no email-first or accountUid
      // fallback and no automatic identity-link creation/relinking is permitted.
      return { facts, employee, employeeId: employee.id, lockVersion: projected.lockVersion };
    } catch { throw new Error('EMPLOYEE_CERTIFICATION_OWNER_DENIED'); }
  };
}

module.exports = { createEmployeeCertificationOwnerReader };
