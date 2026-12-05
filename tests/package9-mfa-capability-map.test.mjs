import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';

const root = new URL('../', import.meta.url);
const read = path => fs.readFileSync(new URL(path, root), 'utf8');
const sha = path => crypto.createHash('sha256').update(fs.readFileSync(new URL(path, root))).digest('hex');
const admin = path => `functions/node_modules/firebase-admin/${path}`;
const dedicated = path => `functions-account-admin/node_modules/firebase-admin/${path}`;
const expected = Object.freeze({
  'package.json': ['8c32bb88cfbaaecb85f282cdde7da98156dea612f80614d86cfeaa6cd2caf5e7', 7964],
  'lib/auth/auth-config.d.ts': ['29a8ec1444766f4308d761b988af77a4213af4ad2b5feb80660a8e399b1f34d4', 26646],
  'lib/auth/auth-api-request.js': ['1ba5e35bdc8151c158dfa4d7835d77972fe958aa08dc1439742358948057f163', 90770],
  'lib/auth/base-auth.d.ts': ['b6eee8f3f0a26e048701c23986ba2eac78957360fe13141a95c2cf1e8ac05aa8', 30255],
  'lib/auth/base-auth.js': ['a16a6b8103b7acd499cfb9175d94128ac4a8d078cc32969d055f67ade97015fe', 47247],
  'lib/auth/user-import-builder.js': ['37d6ba756e05bba7a470e05121d1317eb3263b936f1f1d2dc982425d7407e769', 18269],
  'lib/auth/user-record.d.ts': ['8708b827d3d701cdba0df0aff33d386427c8fc2bcb424592ca888eb97593dd59', 8680]
});

test('both local Admin SDK installations are exact byte-identical 12.7.0 evidence', () => {
  for (const [path, [digest, size]] of Object.entries(expected)) {
    assert.equal(fs.statSync(new URL(admin(path), root)).size, size, path);
    assert.equal(sha(admin(path)), digest, path);
    assert.equal(sha(dedicated(path)), digest, `dedicated ${path}`);
  }
  assert.equal(JSON.parse(read(admin('package.json'))).version, '12.7.0');
});

test('Admin can read factors disable accounts and revoke sessions', () => {
  const types = read(admin('lib/auth/base-auth.d.ts'));
  const records = read(admin('lib/auth/user-record.d.ts'));
  assert.match(types, /getUser\(uid: string\): Promise<UserRecord>/);
  assert.match(types, /updateUser\(uid: string, properties: UpdateRequest\): Promise<UserRecord>/);
  assert.match(types, /revokeRefreshTokens\(uid: string\): Promise<void>/);
  assert.match(records, /readonly multiFactor\?: MultiFactorSettings/);
  assert.match(records, /class TotpMultiFactorInfo/);
  assert.match(records, /class PhoneMultiFactorInfo/);
});

test('Admin MFA update overwrites the list and its typed write shape is phone-only', () => {
  const config = read(admin('lib/auth/auth-config.d.ts'));
  const request = read(admin('lib/auth/auth-api-request.js'));
  const builder = read(admin('lib/auth/user-import-builder.js'));
  assert.match(config, /provided list overwrites the user's[\s\S]*existing list of second factors/);
  assert.match(config, /export type UpdateMultiFactorInfoRequest = UpdatePhoneMultiFactorInfoRequest/);
  assert.match(config, /enrolledFactors: UpdateMultiFactorInfoRequest\[\] \| null/);
  assert.match(request, /request\.multiFactor\.enrolledFactors === null/);
  assert.match(request, /convertMultiFactorInfoToServerFormat/);
  assert.match(builder, /return multiFactorInfo\.factorId === 'phone'/);
  assert.match(builder, /UNSUPPORTED_SECOND_FACTOR/);
  assert.doesNotMatch(config, /UpdateTotpMultiFactorInfoRequest/);
});

test('tracked PAL browser has no implemented MFA enrollment or recovery surface', () => {
  const client = [read('index.html'), read('projects.html'), read('assets/js/config/pal-firebase.js')].join('\n');
  assert.match(client, /firebasejs\/10\.12\.0\/firebase-auth\.js/);
  assert.doesNotMatch(client, /\bmultiFactor\b|\bunenroll\s*\(|PhoneMultiFactorGenerator|TotpMultiFactorGenerator|getMultiFactorResolver|reauthenticateWith/i);
});

test('capability map prohibits server enrollment list rewrites and secret persistence', () => {
  const map = read('PAL_CONTROL/PACKAGE_9_MFA_CAPABILITY_MAP.md');
  assert.match(map, /must not use this surface to enroll a replacement factor or overwrite the subject's MFA list/);
  assert.match(map, /fresh server `getUser` confirmation/);
  assert.match(map, /No injected interface may expose a server-side `enrollFactor`/);
  assert.match(map, /TOTP secret\/phone value into Firestore or audit/);
});
