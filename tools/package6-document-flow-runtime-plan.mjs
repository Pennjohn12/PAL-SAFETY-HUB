// Inactive, bounded issuer foundation. No SDK, filesystem or service access.
import {createHash} from 'node:crypto';
const plans = new WeakSet();
const journeyPlans = new WeakSet();
export const DOCUMENT_HOST_BUNDLE = '0f693bde6dd61798b7601f6fc99396de0a94695793ade0282f43c94c294930d7';
export const documentFlowDeny = () => {throw Error('P6_DOCUMENT_FLOW_DENIED');};
export function exactDocumentFlowRecord(value, keys) {
  if (!value || ![Object.prototype, null].includes(Object.getPrototypeOf(value)) || Reflect.ownKeys(value).length !== keys.length) return documentFlowDeny();
  return Object.fromEntries(keys.map(key => {
    const d = Object.getOwnPropertyDescriptor(value, key);
    if (!d?.enumerable || !Object.hasOwn(d, 'value')) return documentFlowDeny();
    return [key, d.value];
  }));
}
export function documentFlowHash(bytes) {return createHash('sha256').update(bytes).digest('hex');}
export function prepareDocumentFlowRuntimePlan(input) {
  const {owner, sourceBucket, scanBucket} = exactDocumentFlowRecord(input, ['owner', 'sourceBucket', 'scanBucket']);
  if (typeof owner !== 'string' || !/^p6document-[a-f0-9]{32}$/.test(owner) || /[\r\n]/.test(owner)) return documentFlowDeny();
  // These are caller supplied, NOT attestation of a deployed environment.
  for (const name of [sourceBucket, scanBucket]) if (typeof name !== 'string' || !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(name) || /[\r\n]/.test(name)) return documentFlowDeny();
  if (sourceBucket === scanBucket) return documentFlowDeny();
  const plan = Object.freeze({version: 1, owner, intakeId: owner, project: 'pal-safety-hub-staging', sourceBucket, scanBucket,
    intakePath: 'newHireIntakes/' + owner, vaultPath: 'sensitiveIntakeVaults/' + owner,
    bundleSha256: DOCUMENT_HOST_BUNDLE, journalFile: 'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-flow-' + owner + '/OWNED_PATHS.ndjson',
    maxFoundationDocumentPaths: 2, maxFoundationWritesPerCommit: 2, maxJournalBytes: 131072, maxJournalLines: 32,
    file: Object.freeze({name: 'synthetic-document.pdf', label: 'Social Security Card', size: 9, contentType: 'application/pdf', sha256: documentFlowHash('%PDF-test')}),
    executionReady: false, cleanupReady: false, nativeQualified: false,
    scope: 'ISSUER_FOUNDATION_NOT_FULL_JOURNEY',
    missing: Object.freeze(['NATIVE_COMMIT_REQUEST_RESPONSE_ASSOCIATION', 'NATIVE_RESUMABLE_SESSION_REQUEST_RESPONSE_ASSOCIATION',
      'NATIVE_OBJECT_CONTENT_GENERATION_METAGENERATION_AND_CLOSURE', 'VERIFIED_ENVIRONMENT_AND_PRIVATE_SCANNER', 'FULL_JOURNEY_OPERATION_MATRIX'])});
  plans.add(plan); return plan;
}
export function requireDocumentFlowPlan(plan) {if (!plans.has(plan)) return documentFlowDeny();}
// Separate canonical journey bounds; never silently enlarge issuer foundation.
export function prepareDocumentFlowJourneyPlan(input) {
  const base = prepareDocumentFlowRuntimePlan(input);
  const plan = Object.freeze({...base, scope: 'CANONICAL_DOCUMENT_JOURNEY_PREPARATION',
    journalFile: base.journalFile.replace('/OWNED_PATHS.ndjson', '/OWNED_JOURNEY_PATHS.ndjson'),
    maxJournalLines: 64, maxApplicationDocumentPaths: 13, maxApplicationWrites: 31,
    maxJourneyWritesPerCommit: 3, maxWrittenAuditPaths: 8,
    missing: Object.freeze([...base.missing.filter(value=>value!=='FULL_JOURNEY_OPERATION_MATRIX'), 'NATIVE_FULL_JOURNEY_JOURNAL_AND_DYNAMIC_PATH_ADMISSION'])});
  plans.add(plan); journeyPlans.add(plan); return plan;
}
export function requireDocumentFlowJourneyPlan(plan) {if (!journeyPlans.has(plan)) return documentFlowDeny();}
export function documentFlowGrantPaths(plan, authorizationId) {
  requireDocumentFlowPlan(plan);
  if (typeof authorizationId !== 'string' || !/^[A-Za-z0-9_-]{1,180}$/.test(authorizationId) || /[\r\n]/.test(authorizationId)) return documentFlowDeny();
  return Object.freeze({grantPath: 'publicIntakeUploadAuthorizations/' + authorizationId,
    sourcePath: 'quarantine/newHireIntakes/' + plan.intakeId + '/payrollIdUploads/' + authorizationId + '.pdf'});
}
