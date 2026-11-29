// Exact canonical positive-flow budget, distinct from the old five-document plan.
// This is bounded preparation, not a ledger receipt or cleanup authorization.
import {isDeepStrictEqual} from 'node:util';
import {requireDocumentFlowPlan, documentFlowGrantPaths, documentFlowDeny, exactDocumentFlowRecord} from './package6-document-flow-runtime-plan.mjs';
export const DOCUMENT_FLOW_NATIVE_PREREQUISITES = Object.freeze({
  canonicalOnly: true, denialPathsCovered: false, setupWritesCovered: false,
  globallyEmptyBeforeSetup: Object.freeze(['sensitiveVaultAuditEvents', 'sensitiveVaultAuditState', 'sensitiveDownloadApprovals', 'sensitiveFalsePositiveReviews']),
  globalQueueReads: Object.freeze(['sensitiveDownloadApprovals:state=pending:limit=25', 'sensitiveFalsePositiveReviews:state=pending:limit=25']),
  requesterApprovalRead: 'sensitiveDownloadApprovals:intakeId+path+requesterUid+state=approved:limit=1',
  actorDependencies: Object.freeze(['SEPARATE_OFFICE_AND_ADMIN_PROFILE_SNAPSHOTS_BEFORE_AND_AFTER_ACTION',
    'MATCHING_AUTH_USERS_REVOCATION_AND_MFA_EVIDENCE', 'ACTOR_SETUP_AND_TEARDOWN_NOT_ADMITTED_OR_COUNTED']),
  headRestriction: 'PREEXISTING_SHARED_HEAD_MUST_NOT_BE_MODIFIED_RESET_DELETED_OR_RESTORED',
  isolation: 'GENUINELY_ISOLATED_DATABASE_AND_ROUTE_PROVENANCE_REQUIRED_NO_PROJECT_RELABEL_OR_SCHEMA_FORK',
  outsideCanonicalBudget: Object.freeze(['ISSUER_SIGN_FAILURE_CONDITIONAL_GRANT_UPDATE',
    'FAILED_PARTIAL_FINALIZATION_OR_COPY_AND_QUEUE_FAILURE_WRITES', 'DENIED_OR_MISSING_VAULT_READ_AUDIT',
    'EXPIRED_OR_UNAPPROVED_REQUEST_NEW_APPROVAL_AND_DENIAL_AUDIT', 'SCAN_ERROR_OR_DUPLICATE_EVIDENCE_HANDLING',
    'FAILED_AUDIT_OR_APPROVAL_CONSUMPTION_PARTIAL_PROGRESS', 'FALSE_POSITIVE_REQUEST_RESCAN_RELEASE_PATHS']),
  unexpectedOutcome: 'STOP_PRESERVE_PENDING_JOURNAL_AND_OBJECTS_NO_RETRY_NO_CLEANUP_CREDIT',
  executionReady: false, cleanupReady: false
});
function dataArray(value, maximum) {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype) return documentFlowDeny();
  const length = Object.getOwnPropertyDescriptor(value, 'length')?.value;
  if (!Number.isSafeInteger(length) || length > maximum || Reflect.ownKeys(value).length !== length + 1) return documentFlowDeny();
  for (let i = 0; i < length; i++) {const d = Object.getOwnPropertyDescriptor(value, String(i)); if (!d?.enumerable || !Object.hasOwn(d, 'value')) return documentFlowDeny();}
  return value;
}
const stages = [
  ['ISSUE', 2, {publicIntakeUploadAuthorizations: 1, newHireIntakes: 1}, [2, 0, 0], 0],
  ['PUT', 0, {}, [], 1],
  ['FINALIZE', 5, {sensitiveIntakeVaults: 2, newHireIntakes: 1, publicIntakeUploadAuthorizations: 2}, [3, 2], 1],
  ['FINALIZE_REPLAY', 0, {}, [], 0],
  ['STATUS_HELD', 2, {sensitiveVaultAuditEvents: 1, sensitiveVaultAuditState: 1}, [2], 0],
  ['SCAN', 7, {sensitiveIntakeVaults: 2, publicIntakeUploadAuthorizations: 3, sensitiveVaultAuditEvents: 1, sensitiveVaultAuditState: 1}, [2, 3, 2], 0],
  ['STATUS_CLEAN', 2, {sensitiveVaultAuditEvents: 1, sensitiveVaultAuditState: 1}, [2], 0],
  ['REQUEST_APPROVAL', 3, {sensitiveDownloadApprovals: 1, sensitiveVaultAuditEvents: 1, sensitiveVaultAuditState: 1}, [2], 0],
  ['ADMIN_QUEUE', 2, {sensitiveVaultAuditEvents: 1, sensitiveVaultAuditState: 1}, [2], 0],
  ['APPROVE', 1, {sensitiveDownloadApprovals: 1}, [1], 0],
  ['ADMIN_QUEUE_REFRESH', 2, {sensitiveVaultAuditEvents: 1, sensitiveVaultAuditState: 1}, [2], 0],
  ['REQUESTER_STATUS_REFRESH', 2, {sensitiveVaultAuditEvents: 1, sensitiveVaultAuditState: 1}, [2], 0],
  ['DOWNLOAD', 3, {sensitiveVaultAuditEvents: 1, sensitiveVaultAuditState: 1, sensitiveDownloadApprovals: 1}, [2], 0]
];
export const DOCUMENT_FLOW_STAGE_MATRIX = Object.freeze(stages.map(([name, writes, collections, transactionWrites, objectDelta]) =>
  Object.freeze({name, writes, collections: Object.freeze(collections), transactionWrites: Object.freeze(transactionWrites), objectDelta})));
export function checkDocumentFlowStageMatrix(rows) {
  dataArray(rows, 13); if (rows.length !== DOCUMENT_FLOW_STAGE_MATRIX.length) return documentFlowDeny();
  for (const [index, row] of rows.entries()) {
    const value = exactDocumentFlowRecord(row, ['name', 'writes', 'collections', 'transactionWrites', 'objectDelta']);
    exactDocumentFlowRecord(value.collections, Object.keys(DOCUMENT_FLOW_STAGE_MATRIX[index].collections)); dataArray(value.transactionWrites, 3);
    if (!isDeepStrictEqual(value, DOCUMENT_FLOW_STAGE_MATRIX[index])) return documentFlowDeny();
  }
  return Object.freeze({stages: 13, applicationWrites: 31, separateIntakeSeedWrites: 1, uniqueApplicationDocumentPaths: 13,
    maxTransactionWrites: 3, auditEventPaths: 8, objectPaths: 2, sourceObjectMetadataMutations: 1,
    separateDirectWrites: Object.freeze(['REQUEST_APPROVAL:add', 'DOWNLOAD:approval-update']),
    actorSetupIncluded: false, executionReady: false, cleanupReady: false, ownershipCredit: false});
}
export function documentFlowBoundedManifest(plan, input) {
  requireDocumentFlowPlan(plan);
  const {authorizationId, approvalId, auditIds, officeUid, adminUid} = exactDocumentFlowRecord(input, ['authorizationId', 'approvalId', 'auditIds', 'officeUid', 'adminUid']);
  for (const id of [authorizationId, approvalId, officeUid, adminUid]) if (typeof id !== 'string' || !/^[A-Za-z0-9_-]{8,180}$/.test(id) || /[\r\n]/.test(id)) return documentFlowDeny();
  dataArray(auditIds, 8); if (officeUid === adminUid || auditIds.length !== 8 || new Set(auditIds).size !== 8) return documentFlowDeny();
  for (const id of auditIds) if (typeof id !== 'string' || !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(id)) return documentFlowDeny();
  const grant = documentFlowGrantPaths(plan, authorizationId);
  const documents = [plan.intakePath, grant.grantPath, plan.vaultPath, 'sensitiveDownloadApprovals/' + approvalId,
    'sensitiveVaultAuditState/head', ...auditIds.map(id => 'sensitiveVaultAuditEvents/' + id)];
  if (new Set(documents).size !== 13) return documentFlowDeny();
  return Object.freeze({documents: Object.freeze(documents),
    objects: Object.freeze([Object.freeze({bucket: plan.sourceBucket, path: grant.sourcePath}),
      Object.freeze({bucket: plan.scanBucket, path: 'initial-scans/' + authorizationId + '/' + plan.file.name})]),
    readOnlyProfileDependencies: Object.freeze(['users/' + officeUid, 'users/' + adminUid]),
    prerequisites: DOCUMENT_FLOW_NATIVE_PREREQUISITES,
    requiredBeforeWrites: Object.freeze(['ALL_OWNED_DOCUMENT_AND_OBJECT_PATHS_ABSENT', 'SHARED_AUDIT_HEAD_ABSENT_AND_EXCLUSIVE',
      'NATIVE_CONDITIONAL_CREATE_PRECONDITIONS', 'GLOBAL_PENDING_APPROVAL_QUERY_ISOLATION', 'EXACT_SEPARATE_ACTOR_AND_MFA_BINDINGS']),
    requiredBeforeCleanup: Object.freeze(['FULL_REQUEST_RESPONSE_CONTENT_AND_TIMESTAMP_VERSION_WITNESSES',
      'EXACT_OBJECT_GENERATION_METAGENERATION_AND_BYTES', 'DURABLE_PREWRITE_JOURNAL', 'ALL_ASYNC_WITNESSES_STREAMS_AND_HOST_CLOSED',
      'RECHECK_ENTIRE_MANIFEST_BEFORE_ANY_DELETE', 'SEPARATE_EXACT_EXECUTION_AND_CLEANUP_APPROVAL']),
    executionReady: false, cleanupReady: false, ownershipCredit: false});
}
