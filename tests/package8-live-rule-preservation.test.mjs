import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

const root = new URL('../', import.meta.url);
const namespaces = ['employeeIdentityLinks', 'employeeIdentityClaims', 'employeeIdentityOperations', 'employeeIdentityAudit'];
for (const [kind, variable, fallback, size, digest] of [
  ['firestore', 'document', 'document', 13778, '54565e484da85ec99c0efb4f77183ad0f9e578ab0e39a065083a747d8d0509af'],
  ['storage', 'path', 'allPaths', 4533, '2fb5033fa5ab6ad8bb95e4c33dba8b6e91fc1f74d74f339831d97cd38b7e2abf'],
]) {
  test(`${kind} candidate preserves every active baseline byte outside four deny blocks`, () => {
    const candidate = readFileSync(new URL(`${kind}.employee-link.staging.rules`, root));
    const addition = ['    // Package 8 browser namespaces remain backend-only.', ...namespaces.map(name => `    match /${name}/{${variable}=**} { allow read, write: if false; }`), '', ''].join('\r\n');
    const text = candidate.toString('utf8');
    assert.equal(text.split(addition).length, 2);
    assert.ok(text.includes(addition + `    match /{${fallback}=**} {`));
    let restoredText = text.replace(addition, '');
    if (kind === 'firestore') {
      const hardenedGuards = [
        "affectedKeys().hasOnly(['name', 'phone', 'updatedAt'])",
        "affectedKeys().hasOnly([\r\n            'documents',",
        "affectedKeys().hasOnly([\r\n            'documentData',"
      ];
      for (const guard of hardenedGuards) {
        assert.equal(restoredText.split(guard).length, 2, `expected one hardened guard: ${guard}`);
        restoredText = restoredText.replace(guard, guard.replace('affectedKeys', 'changedKeys'));
      }
    }
    const restored = Buffer.from(restoredText, 'utf8');
    assert.equal(restored.length, size);
    assert.equal(createHash('sha256').update(restored).digest('hex'), digest);
    for (const name of namespaces) assert.equal(text.split(`match /${name}/`).length, 2);
  });
}
test('live rules configuration contains only the isolated pair', () => {
  assert.deepEqual(JSON.parse(readFileSync(new URL('firebase.employee-link.rules.staging.json', root))), {
    firestore: { rules: 'firestore.employee-link.staging.rules' }, storage: { rules: 'storage.employee-link.staging.rules' },
  });
});
