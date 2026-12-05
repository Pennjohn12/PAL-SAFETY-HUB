import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';

const uid = 'member-uid';
const email = 'member@example.invalid';
const ruleFiles = ['firestore.rules', 'firestore.employee-link.staging.rules'];

const base = Object.freeze({
  signedIn: true, verified: true, profileExists: true, disabled: false,
  role: 'employee', accessLevel: 'employee', status: 'active', accountState: 'active',
  bootstrapAdmin: false, admin: false, isAdmin: false,
  createdBy: 'creator-uid', memberUids: [uid], memberEmails: [], foremanUids: [], foremanEmails: [],
  affectedKeysAllowed: true
});

function activeProfile(fact) {
  return fact.signedIn && fact.verified && fact.profileExists &&
    (fact.disabled === undefined || fact.disabled === false) && fact.role !== 'disabled' &&
    fact.accessLevel !== 'disabled' && (fact.status === undefined || fact.status === 'active') &&
    (fact.accountState === undefined || fact.accountState === 'active');
}

function officeAuthority(fact) {
  return fact.bootstrapAdmin || fact.admin === true || fact.isAdmin === true ||
    ['admin', 'administrator', 'owner', 'office', 'project manager', 'project_manager'].includes(fact.role) ||
    ['admin', 'owner', 'office'].includes(fact.accessLevel);
}

function isOffice(fact) {
  return activeProfile(fact) && officeAuthority(fact);
}

function directProjectMembership(fact) {
  return fact.createdBy === uid ||
    (Array.isArray(fact.memberUids) && fact.memberUids.includes(uid)) ||
    (Array.isArray(fact.memberEmails) && fact.memberEmails.includes(email)) ||
    (Array.isArray(fact.foremanUids) && fact.foremanUids.includes(uid)) ||
    (Array.isArray(fact.foremanEmails) && fact.foremanEmails.includes(email));
}

function currentDecision(fact) {
  const office = isOffice(fact);
  const projectMember = activeProfile(fact) && (office || directProjectMembership(fact));
  return fact.signedIn && (office || (projectMember && fact.affectedKeysAllowed));
}

function proposedDecision(fact) {
  return activeProfile(fact) && (officeAuthority(fact) ||
    (directProjectMembership(fact) && fact.affectedKeysAllowed));
}

const row = overrides => ({ ...base, ...overrides });
const cases = [
  ['active UID member allowed', row({})],
  ['active UID member restricted keys denied', row({ affectedKeysAllowed: false })],
  ['active creator with missing arrays allowed', row({ createdBy: uid, memberUids: undefined, memberEmails: undefined, foremanUids: undefined, foremanEmails: undefined })],
  ['active email member allowed', row({ memberUids: [], memberEmails: [email] })],
  ['active foreman UID member allowed', row({ memberUids: [], foremanUids: [uid] })],
  ['active foreman email member allowed', row({ memberUids: [], foremanEmails: [email] })],
  ['non-list arrays do not grant', row({ createdBy: 'other', memberUids: uid, memberEmails: email, foremanUids: uid, foremanEmails: email })],
  ['active nonmember denied', row({ createdBy: 'other', memberUids: [], memberEmails: [], foremanUids: [], foremanEmails: [] })],
  ['office keeps unrestricted update branch', row({ role: 'office', createdBy: 'other', memberUids: [], affectedKeysAllowed: false })],
  ['admin flag keeps unrestricted update branch', row({ admin: true, createdBy: 'other', memberUids: [], affectedKeysAllowed: false })],
  ['bootstrap admin keeps unrestricted update branch', row({ bootstrapAdmin: true, createdBy: 'other', memberUids: [], affectedKeysAllowed: false })],
  ['signed out denied', row({ signedIn: false })],
  ['unverified denied', row({ verified: false })],
  ['missing profile denied', row({ profileExists: false })],
  ['disabled boolean denied', row({ disabled: true })],
  ['disabled role denied', row({ role: 'disabled' })],
  ['disabled access denied', row({ accessLevel: 'disabled' })],
  ['pending status denied', row({ status: 'pending' })],
  ['unknown status denied', row({ status: 'mystery' })],
  ['pending account state denied', row({ accountState: 'pending' })],
  ['unknown account state denied', row({ accountState: 'mystery' })],
  ['missing lifecycle fields remain compatible', row({ disabled: undefined, status: undefined, accountState: undefined })],
  ['unknown active role with UID membership remains allowed', row({ role: 'unknown-role', accessLevel: 'unknown-level' })]
];

test('Boolean grant results are equivalent over reviewed edge cases; Firestore runtime behavior remains emulator-gated', () => {
  for (const [name, fact] of cases) {
    assert.equal(proposedDecision(fact), currentDecision(fact), name);
  }
});

test('equivalence holds for the complete abstract active/office/direct/affected truth table', () => {
  for (const active of [false, true]) for (const office of [false, true]) {
    for (const direct of [false, true]) for (const affected of [false, true]) {
      const reachableOffice = active && office;
      const current = reachableOffice || (active && (reachableOffice || direct) && affected);
      const proposed = active && (office || (direct && affected));
      assert.equal(proposed, current, JSON.stringify({ active, office, direct, affected }));
    }
  }
});

test('both rules use the shared actual authority and membership helpers in the factored project update', () => {
  for (const filename of ruleFiles) {
    const source = fs.readFileSync(new URL(`../${filename}`, import.meta.url), 'utf8');
    const block = source.slice(source.indexOf('match /projects/{projectId}'), source.indexOf('allow delete: if false;', source.indexOf('match /projects/{projectId}')));
    const update = block.slice(block.indexOf('allow update:'), block.length);
    assert.match(source, /function hasAdminAuthority\(\)/, filename);
    assert.match(source, /function hasOfficeAuthority\(\)/, filename);
    assert.match(source, /function hasDirectProjectMembership\(project\)/, filename);
    assert.match(source, /function isOffice\(\) \{\s*return activeProfile\(\) && hasOfficeAuthority\(\);/, filename);
    assert.match(source, /function isProjectMember\(project\) \{\s*return activeProfile\(\) && \(hasOfficeAuthority\(\) \|\| hasDirectProjectMembership\(project\)\);/, filename);
    assert.match(update, /allow update: if activeProfile\(\) && \(/, filename);
    assert.match(update, /hasOfficeAuthority\(\) \|\|/, filename);
    assert.match(update, /hasDirectProjectMembership\(resource\.data\)/, filename);
    assert.match(update, /affectedKeys\(\)\.hasOnly\(\[/, filename);
    assert.doesNotMatch(update, /isProjectMember\(resource\.data\)/, filename);
    assert.doesNotMatch(update, /changedKeys\(\)/, filename);
  }
});
