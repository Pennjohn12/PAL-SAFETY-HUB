import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';

const PROJECT = 'pal-safety-hub-staging';
const AUTHORIZATION_ID = 'PAL_SYNTHETIC_AUTH_STAGING_RETRY_A8302026';
const INTAKE_ID = 'PAL-SYNTHETIC-P6-PROD-RETRY-STAGINGA8302026';
const NAME = 'pal-synthetic-retry-proof.pdf';
const CONTENT_TYPE = 'application/pdf';
const FIREBASE_BUCKET = 'pal-safety-hub-staging.firebasestorage.app';
const ISOLATED_BUCKETS = ['pal-safety-hub-staging-clamav-unscanned', 'pal-safety-hub-staging-clamav-clean', 'pal-safety-hub-staging-clamav-quarantine'];
const PATH = `quarantine/newHireIntakes/${INTAKE_ID}/certUploads/${AUTHORIZATION_ID}.pdf`;
const SCAN_PATH = `initial-scans/${AUTHORIZATION_ID}/${NAME}`;
const MANIFEST_PATH = '/home/jvpanettiere/.pal-package6-staging-retry-manifest.json';
const BYTES = Buffer.from('%PDF-1.4\n% PAL SYNTHETIC RETRY PROOF ONLY\n1 0 obj<</Type/Catalog>>endobj\n%%EOF\n');
const SHA256 = crypto.createHash('sha256').update(BYTES).digest('hex');
const action = process.argv[2];
if (!['setup', 'verify-first', 'verify-second', 'cleanup', 'absence'].includes(action)) throw new Error('Invalid bounded action');
const token = execFileSync('gcloud', ['auth', 'print-access-token'], { encoding: 'utf8' }).trim();

function firestoreValue(value) {
  if (typeof value === 'string') return { stringValue: value };
  if (typeof value === 'number') return { integerValue: String(value) };
  if (typeof value === 'boolean') return { booleanValue: value };
  if (Array.isArray(value)) return { arrayValue: { values: value.map(firestoreValue) } };
  return { mapValue: { fields: Object.fromEntries(Object.entries(value).map(([key, item]) => [key, firestoreValue(item)])) } };
}
function decode(value) {
  if (!value) return null;
  for (const key of ['stringValue', 'booleanValue', 'timestampValue']) if (key in value) return value[key];
  if ('integerValue' in value) return Number(value.integerValue);
  if ('arrayValue' in value) return (value.arrayValue.values || []).map(decode);
  if ('mapValue' in value) return Object.fromEntries(Object.entries(value.mapValue.fields || {}).map(([key, item]) => [key, decode(item)]));
  return null;
}
function decodedDocument(document) { return document ? Object.fromEntries(Object.entries(document.fields || {}).map(([key, value]) => [key, decode(value)])) : null; }
function fields(value) { return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, firestoreValue(item)])); }
function documentUrl(collection, id) { return `https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents/${collection}/${id}`; }
async function exactDocument(collection, id) {
  const response = await fetch(documentUrl(collection, id), { headers: { Authorization: `Bearer ${token}` } });
  if (response.status === 404) return null;
  if (!response.ok) throw new Error(`Exact document read failed (${response.status})`);
  return response.json();
}
async function createDocument(collection, id, value) {
  const response = await fetch(`https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents/${collection}?documentId=${encodeURIComponent(id)}`,
    { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ fields: fields(value) }) });
  if (!response.ok) throw new Error(`Create-only synthetic document failed (${response.status})`);
}
async function deleteDocument(collection, id) {
  const response = await fetch(documentUrl(collection, id), { method: 'DELETE', headers: { Authorization: `Bearer ${token}` } });
  if (![200, 404].includes(response.status)) throw new Error(`Exact document delete failed (${response.status})`);
}
function objectUrl(bucket, name, suffix = '') { return `https://storage.googleapis.com/storage/v1/b/${bucket}/o/${encodeURIComponent(name)}${suffix}`; }
async function objectMetadata(bucket, name) {
  const response = await fetch(objectUrl(bucket, name), { headers: { Authorization: `Bearer ${token}` } });
  if (response.status === 404) return null;
  if (!response.ok) throw new Error(`Exact object metadata failed (${response.status})`);
  return response.json();
}
async function uploadOriginal() {
  const boundary = `pal-${crypto.randomUUID()}`;
  const metadata = JSON.stringify({ name: PATH, contentType: CONTENT_TYPE, cacheControl: 'private, no-store, max-age=0', metadata: { palSha256: SHA256, palSyntheticPackage6Retry: 'true' } });
  const body = Buffer.concat([Buffer.from(`--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${metadata}\r\n--${boundary}\r\nContent-Type: ${CONTENT_TYPE}\r\n\r\n`), BYTES, Buffer.from(`\r\n--${boundary}--\r\n`)]);
  const response = await fetch(`https://storage.googleapis.com/upload/storage/v1/b/${FIREBASE_BUCKET}/o?uploadType=multipart&ifGenerationMatch=0`, { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': `multipart/related; boundary=${boundary}` }, body });
  if (!response.ok) throw new Error(`Create-only synthetic object failed (${response.status})`);
  return response.json();
}
function baseManifest(generation) { return { project: PROJECT, authorizationId: AUTHORIZATION_ID, intakeId: INTAKE_ID, originalPath: PATH, scanPath: SCAN_PATH, size: BYTES.length, contentType: CONTENT_TYPE, sha256: SHA256, originalGeneration: String(generation), isolated: {}, created: {} }; }
function saveManifest(manifest) { fs.writeFileSync(MANIFEST_PATH, `${JSON.stringify(manifest)}\n`, { mode: 0o600 }); }
function loadManifest() {
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
  if (manifest.project !== PROJECT || manifest.authorizationId !== AUTHORIZATION_ID || manifest.intakeId !== INTAKE_ID || manifest.originalPath !== PATH || manifest.scanPath !== SCAN_PATH || manifest.sha256 !== SHA256 || manifest.size !== BYTES.length || manifest.contentType !== CONTENT_TYPE) throw new Error('Manifest binding rejected');
  return manifest;
}
function identity(manifest) { return { path: PATH, generation: manifest.originalGeneration, size: manifest.size, contentType: manifest.contentType, sha256: manifest.sha256 }; }
function sameIdentity(left, right) { return JSON.stringify(left) === JSON.stringify(right); }
async function validateDocuments(manifest, terminal = false) {
  const authorization = decodedDocument(await exactDocument('publicIntakeUploadAuthorizations', AUTHORIZATION_ID));
  const intake = decodedDocument(await exactDocument('newHireIntakes', INTAKE_ID));
  const expected = identity(manifest);
  const records = (intake?.certFiles || []).filter(item => item.path === PATH);
  if (!authorization || !intake || authorization.palSyntheticPackage6Retry !== true || intake.palSyntheticPackage6Retry !== true || authorization.intakeId !== INTAKE_ID || authorization.folder !== 'certUploads' || authorization.path !== PATH || !sameIdentity(authorization.objectIdentity, expected) || records.length !== 1 || records[0].palSyntheticPackage6Retry !== true || !sameIdentity(records[0].objectIdentity, expected)) throw new Error('Synthetic document ownership rejected');
  if (terminal && (authorization.state !== 'scan-clean' || records[0].malwareScanStatus !== 'clean' || records[0].securityStatus !== 'verified-clean' || records[0].downloadable !== false)) throw new Error('Terminal state rejected');
}
function validateOriginal(metadata, manifest) { return metadata && String(metadata.generation) === manifest.originalGeneration && Number(metadata.size) === manifest.size && metadata.contentType === manifest.contentType && metadata.metadata?.palSha256 === manifest.sha256 && metadata.metadata?.palSyntheticPackage6Retry === 'true'; }
function validateIsolated(metadata, manifest) {
  const envelope = metadata?.metadata || {};
  return metadata && metadata.name === SCAN_PATH && Number(metadata.size) === manifest.size && metadata.contentType === manifest.contentType && envelope.palInitialScanAuthorizationId === AUTHORIZATION_ID && envelope.palInitialScanIntakeId === INTAKE_ID && envelope.palInitialScanFolder === 'certUploads' && envelope.palOriginalPath === PATH && envelope.palOriginalGeneration === manifest.originalGeneration && Number(envelope.palOriginalSize) === manifest.size && envelope.palOriginalContentType === manifest.contentType && envelope.palOriginalSha256 === manifest.sha256 && envelope.palInitialScanObjectPath === SCAN_PATH;
}
async function deleteBoundObject(bucket, name, generation, validator) {
  const metadata = await objectMetadata(bucket, name);
  if (!metadata) return;
  if (String(metadata.generation) !== String(generation) || !validator(metadata)) throw new Error('Object cleanup binding rejected');
  const response = await fetch(objectUrl(bucket, name, `?ifGenerationMatch=${encodeURIComponent(generation)}`), { method: 'DELETE', headers: { Authorization: `Bearer ${token}` } });
  if (![204, 404].includes(response.status)) throw new Error(`Exact generation object delete failed (${response.status})`);
}
async function auditEvents() {
  const response = await fetch(`https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents:runQuery`, { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ structuredQuery: { from: [{ collectionId: 'sensitiveVaultAuditEvents' }], where: { fieldFilter: { field: { fieldPath: 'intakeId' }, op: 'EQUAL', value: { stringValue: INTAKE_ID } } }, limit: 5 } }) });
  if (!response.ok) throw new Error(`Bounded audit query failed (${response.status})`);
  return (await response.json()).filter(row => row.document).map(row => ({ id: row.document.name.split('/').pop(), ...decodedDocument(row.document) }));
}
async function setup() {
  if (fs.existsSync(MANIFEST_PATH)) throw new Error('Manifest already exists');
  if (await exactDocument('newHireIntakes', INTAKE_ID) || await exactDocument('publicIntakeUploadAuthorizations', AUTHORIZATION_ID) || await objectMetadata(FIREBASE_BUCKET, PATH)) throw new Error('Synthetic target already exists');
  for (const bucket of ISOLATED_BUCKETS) if (await objectMetadata(bucket, SCAN_PATH)) throw new Error('Synthetic isolated target already exists');
  let manifest;
  try {
    const uploaded = await uploadOriginal();
    manifest = baseManifest(uploaded.generation); manifest.created.original = true; saveManifest(manifest);
    const expected = identity(manifest);
    const record = { name: NAME, type: 'OSHA 30 / OSHA 10', path: PATH, size: manifest.size, contentType: CONTENT_TYPE, malwareScanStatus: 'pending', securityStatus: 'quarantined', downloadable: false, palSyntheticPackage6Retry: true, objectIdentity: expected };
    await createDocument('newHireIntakes', INTAKE_ID, { palSyntheticPackage6Retry: true, status: 'PAL SYNTHETIC RETRY ONLY', certFiles: [record] }); manifest.created.intake = true; saveManifest(manifest);
    await createDocument('publicIntakeUploadAuthorizations', AUTHORIZATION_ID, { intakeId: INTAKE_ID, folder: 'certUploads', state: 'scan-queue-failed', scanQueueError: 'PAL-synthetic-forced-failure', name: NAME, type: record.type, path: PATH, size: manifest.size, contentType: CONTENT_TYPE, palSyntheticPackage6Retry: true, objectIdentity: expected }); manifest.created.authorization = true; saveManifest(manifest);
  } catch (error) {
    if (manifest?.created.authorization) await deleteDocument('publicIntakeUploadAuthorizations', AUTHORIZATION_ID).catch(() => {});
    if (manifest?.created.intake) await deleteDocument('newHireIntakes', INTAKE_ID).catch(() => {});
    if (manifest?.created.original) await deleteBoundObject(FIREBASE_BUCKET, PATH, manifest.originalGeneration, metadata => validateOriginal(metadata, manifest)).catch(() => {});
    throw error;
  }
  console.log(JSON.stringify({ status: 'SETUP', authorizationId: AUTHORIZATION_ID, intakeId: INTAKE_ID, generation: manifest.originalGeneration, size: manifest.size, sha256: manifest.sha256 }));
}
async function verify(first) {
  const manifest = loadManifest();
  await validateDocuments(manifest, true);
  if (!validateOriginal(await objectMetadata(FIREBASE_BUCKET, PATH), manifest)) throw new Error('Original identity rejected');
  const seen = {};
  for (const bucket of ISOLATED_BUCKETS) { const metadata = await objectMetadata(bucket, SCAN_PATH); if (metadata) { if (!validateIsolated(metadata, manifest)) throw new Error('Isolated identity rejected'); seen[bucket] = String(metadata.generation); } }
  if (!seen[ISOLATED_BUCKETS[1]] || seen[ISOLATED_BUCKETS[0]] || seen[ISOLATED_BUCKETS[2]]) throw new Error('Isolated terminal placement rejected');
  const matching = (await auditEvents()).filter(event => event.action === 'scan-result' && event.correlationId === AUTHORIZATION_ID);
  if (matching.length !== 1 || !/^[a-f0-9]{64}$/.test(matching[0].eventHash || '')) throw new Error('Audit idempotency rejected');
  const proof = { isolated: seen, auditEventId: matching[0].id, auditEventHash: matching[0].eventHash };
  if (first) { manifest.proof = proof; manifest.isolated = seen; saveManifest(manifest); } else if (JSON.stringify(proof) !== JSON.stringify(manifest.proof)) throw new Error('Second-run terminal proof changed');
  console.log(JSON.stringify({ status: first ? 'VERIFY_FIRST' : 'VERIFY_SECOND', terminal: 'scan-clean', correlatedAuditEvents: 1, auditEventId: proof.auditEventId, unchanged: !first }));
}
async function cleanup() {
  const manifest = loadManifest();
  await validateDocuments(manifest, false);
  const isolated = { ...manifest.isolated };
  for (const bucket of ISOLATED_BUCKETS) { const metadata = await objectMetadata(bucket, SCAN_PATH); if (metadata && !isolated[bucket]) { if (!validateIsolated(metadata, manifest)) throw new Error('Unrecorded isolated object rejected'); isolated[bucket] = String(metadata.generation); } }
  await deleteDocument('publicIntakeUploadAuthorizations', AUTHORIZATION_ID);
  await deleteDocument('newHireIntakes', INTAKE_ID);
  await deleteBoundObject(FIREBASE_BUCKET, PATH, manifest.originalGeneration, metadata => validateOriginal(metadata, manifest));
  for (const bucket of ISOLATED_BUCKETS) if (isolated[bucket]) await deleteBoundObject(bucket, SCAN_PATH, isolated[bucket], metadata => validateIsolated(metadata, manifest));
  await new Promise(resolve => setTimeout(resolve, 45000));
  for (const bucket of ISOLATED_BUCKETS) { const metadata = await objectMetadata(bucket, SCAN_PATH); if (metadata) { if (!validateIsolated(metadata, manifest)) throw new Error('Late isolated object rejected'); await deleteBoundObject(bucket, SCAN_PATH, metadata.generation, item => validateIsolated(item, manifest)); } }
  if (await exactDocument('publicIntakeUploadAuthorizations', AUTHORIZATION_ID) || await exactDocument('newHireIntakes', INTAKE_ID) || await objectMetadata(FIREBASE_BUCKET, PATH)) throw new Error('Synthetic cleanup absence failed');
  for (const bucket of ISOLATED_BUCKETS) if (await objectMetadata(bucket, SCAN_PATH)) throw new Error('Synthetic isolated cleanup absence failed');
  fs.rmSync(MANIFEST_PATH);
  console.log(JSON.stringify({ status: 'CLEANUP', exactDocumentsAbsent: 2, exactObjectsAbsent: 4, retainedAuditCorrelation: AUTHORIZATION_ID }));
}
async function absence() {
  if (await exactDocument('publicIntakeUploadAuthorizations', AUTHORIZATION_ID) || await exactDocument('newHireIntakes', INTAKE_ID)
      || await objectMetadata(FIREBASE_BUCKET, PATH)) throw new Error('Synthetic exact absence failed');
  for (const bucket of ISOLATED_BUCKETS) if (await objectMetadata(bucket, SCAN_PATH)) throw new Error('Synthetic isolated exact absence failed');
  console.log(JSON.stringify({ status: 'ABSENCE', exactDocumentsAbsent: 2, exactObjectsAbsent: 4 }));
}

if (action === 'setup') await setup();
if (action === 'verify-first') await verify(true);
if (action === 'verify-second') await verify(false);
if (action === 'cleanup') await cleanup();
if (action === 'absence') await absence();
