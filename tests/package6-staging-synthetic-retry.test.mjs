import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const source = fs.readFileSync(new URL('../tools/package6-staging-synthetic-retry.mjs', import.meta.url), 'utf8');
const stagingEnv = fs.readFileSync(new URL('../functions-public-intake/.env.pal-safety-hub-staging', import.meta.url), 'utf8');

test('Staging retry harness is hard-pinned and unmistakably synthetic', () => {
  assert.match(source, /const PROJECT = 'pal-safety-hub-staging'/);
  assert.match(source, /PAL-SYNTHETIC-P6-PROD-RETRY-STAGINGA8302026/);
  assert.match(source, /PAL_SYNTHETIC_AUTH_STAGING_RETRY_A8302026/);
  assert.doesNotMatch(source, /pal-safety-hub';/);
  assert.match(stagingEnv, /^PAL_INITIAL_SCAN_RETRY_MODE=disabled$/m);
  assert.match(stagingEnv, /^PAL_INITIAL_SCAN_RETRY_AUTHORIZATION_ID=$/m);
});

test('setup preflights every exact object and tracks only successful creates', () => {
  assert.match(source, /for \(const bucket of ISOLATED_BUCKETS\) if \(await objectMetadata\(bucket, SCAN_PATH\)\)/);
  assert.match(source, /manifest\.created\.original = true/);
  assert.match(source, /manifest\.created\.intake = true/);
  assert.match(source, /manifest\.created\.authorization = true/);
  assert.match(source, /if \(manifest\?\.created\.authorization\)/);
  assert.match(source, /ifGenerationMatch=0/);
});

test('cleanup requires manifest generation envelope and document ownership', () => {
  assert.match(source, /String\(metadata\.generation\) !== String\(generation\)/);
  assert.match(source, /palInitialScanAuthorizationId === AUTHORIZATION_ID/);
  assert.match(source, /palInitialScanIntakeId === INTAKE_ID/);
  assert.match(source, /palOriginalGeneration === manifest\.originalGeneration/);
  assert.match(source, /Synthetic document ownership rejected/);
  assert.match(source, /ifGenerationMatch=\$\{encodeURIComponent\(generation\)\}/);
  assert.match(source, /setTimeout\(resolve, 45000\)/);
  assert.match(source, /action === 'absence'/);
  assert.match(source, /exactObjectsAbsent: 4/);
});

test('verification proves terminal identity and one unchanged correlated audit', () => {
  assert.match(source, /authorization\.state !== 'scan-clean'/);
  assert.match(source, /records\[0\]\.downloadable !== false/);
  assert.match(source, /fieldPath: 'intakeId'/);
  assert.match(source, /limit: 5/);
  assert.match(source, /matching\.length !== 1/);
  assert.match(source, /Second-run terminal proof changed/);
  assert.doesNotMatch(source, /listDocuments|collectionGroup|storage ls|users:list/);
});

test('harness prints no token object bytes or response bodies', () => {
  assert.doesNotMatch(source, /console\.log\([^\n]*(token|BYTES)/);
  assert.doesNotMatch(source, /password|idToken|signedUrl/i);
  assert.doesNotMatch(source, /response\.text\(/);
});
