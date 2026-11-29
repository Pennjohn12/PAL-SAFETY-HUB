// Inactive create-new/write/fsync preparation. Tests inject memory IO only.
// The host must qualify the fresh private root and real IO; true is not durability.
import {requireDocumentFlowPlan, requireDocumentFlowJourneyPlan, documentFlowDeny, exactDocumentFlowRecord, documentFlowGrantPaths} from './package6-document-flow-runtime-plan.mjs';
import {types} from 'node:util';
import scanPolicy from '../functions-public-intake/initial-scan-policy.js';
const KINDS = Object.freeze(['INTAKE_CREATE', 'ISSUER_COMMIT', 'ISSUER_SESSION']);
const OBJECT_STAGES=Object.freeze(['SESSION_POST','SOURCE_PUT','SOURCE_METADATA','SCAN_COPY']);
const constructions = new WeakMap();
export function createDocumentFlowJournal(plan, io) {
  requireDocumentFlowPlan(plan);
  if (plan.scope !== 'ISSUER_FOUNDATION_NOT_FULL_JOURNEY') return documentFlowDeny();
  return createJournal(plan, io, false);
}
export function createDocumentFlowJourneyJournal(plan, io) {
  requireDocumentFlowJourneyPlan(plan); return createJournal(plan, io, true);
}
function createJournal(plan, io, journey) {
  requireDocumentFlowPlan(plan);
  const ports = exactDocumentFlowRecord(io, ['openSync', 'writeSync', 'fsyncSync', 'closeSync']);
  if (Object.values(ports).some(fn => typeof fn !== 'function')) return documentFlowDeny();
  if (constructions.has(plan)) {constructions.get(plan).unsafe = true; return documentFlowDeny();}
  const construction = {unsafe: false}; constructions.set(plan, construction);
  let fd, used = false, closed = false, busy = false, unsafe = false, closeRequested = false, closeAttempts = 0, primary = null, bytes = 0, lines = 0, sequence = 0;
  const pending = new Map(), completed = new Set(), failures = [], closureFailures = [];
  let plannedWrites = 0, grantPath = null, approvalPath = null;
  const writtenPaths = new Set(), auditPaths = new Set();
  let objectStage=0,plannedObjectEvents=0,sourceGeneration=null,sourceMetageneration=null,sessionEvidence=null;
  const error = () => Object.assign(Error('P6_DOCUMENT_JOURNAL_FAILED'), {primary, closureFailures: Object.freeze([...closureFailures])});
  const fail = code => {unsafe = true; primary ??= code; if (!failures.includes(code)) failures.push(code); throw error();};
  function current() {if (unsafe || construction.unsafe || closed || busy) return fail('CLOSED_OR_REENTRANT');}
  function closeOwned() {
    if (fd === undefined) return;
    const owned = fd; fd = undefined; closeAttempts++; // consume before invoking the untrusted port
    try {ports.closeSync(owned);} catch {unsafe = true; closureFailures.push('CLOSE_FAILED');}
  }
  function persist(row, create = false) {
    current(); if (create ? used : !used) return fail('ORDER');
    const value = Buffer.from(JSON.stringify(row) + '\n');
    if (value.length > 16384 || bytes + value.length > plan.maxJournalBytes || lines >= plan.maxJournalLines) return fail('LIMIT');
    busy = true; let failed = false, operation = create ? 'OPEN' : 'WRITE';
    try {
      if (create) {
        used = true; const opened = ports.openSync(plan.journalFile, 'wx', 0o600);
        if (!Number.isSafeInteger(opened) || opened < 0) return fail('OPEN_INVALID');
        fd = opened; // only a verified descriptor becomes ours to close
        if (unsafe || construction.unsafe) return fail('OPEN_REENTRY');
      }
      // A short/uncertain write is terminal; never loop, append again or retry.
      operation = 'WRITE';
      if (ports.writeSync(fd, value) !== value.length || unsafe || construction.unsafe) return fail('WRITE');
      operation = 'FSYNC';
      ports.fsyncSync(fd); if (unsafe || construction.unsafe) return fail('FSYNC'); bytes += value.length; lines++;
    } catch {failed = true; unsafe = true; primary ??= operation;}
    finally {busy = false; if (closeRequested) {closed = true; closeOwned();}}
    if (failed || unsafe) throw error();
  }
  try {
    persist({version: 1, scope: journey ? 'P6_DOCUMENT_JOURNEY_PREPARATION_ONLY' : 'P6_DOCUMENT_FLOW_PREPARATION_ONLY', owner: plan.owner,
      bundleSha256: plan.bundleSha256, intakePath: plan.intakePath, sourceBucket: plan.sourceBucket, scanBucket: plan.scanBucket}, true);
  } catch {
    // No API was returned. Close our valid descriptor once; never delete,
    // reopen or retry. Report sanitized primary AND closure failure separately.
    unsafe = true; primary ??= 'CONSTRUCT'; closed = true; closeOwned(); throw error();
  }
  function digest(value) {if (typeof value !== 'string' || value.length !== 64 || !/^[a-f0-9]{64}$/.test(value)) return fail('DIGEST'); return value;}
  return Object.freeze({
    before(input) {
      current(); let kind, paths, requestSha256;
      if (journey && types.isProxy(input)) return fail('SCHEMA');
      try {({kind, paths, requestSha256} = exactDocumentFlowRecord(input, ['kind', 'paths', 'requestSha256']));} catch {return fail('SCHEMA');}
      if (!Array.isArray(paths) || (journey && types.isProxy(paths)) || Object.getPrototypeOf(paths) !== Array.prototype) return fail('PATHS_SCHEMA');
      const length = Object.getOwnPropertyDescriptor(paths, 'length')?.value;
      if (!Number.isInteger(length) || length < 1 || length > (journey ? 3 : 2) || Reflect.ownKeys(paths).length !== length + 1) return fail('PATHS_SCHEMA');
      for (let i = 0; i < length; i++) {const d = Object.getOwnPropertyDescriptor(paths, String(i)); if (!d?.enumerable || !Object.hasOwn(d, 'value')) return fail('PATHS_SCHEMA');}
      if (!(journey ? kind === 'JOURNEY_WRITE' : KINDS.includes(kind)) || new Set(paths).size !== paths.length
        || paths.some(path => typeof path !== 'string' || path.length > 1024 || /[\r\n\0]/.test(path))) return fail('PLAN');
      const proposedPaths = new Set(writtenPaths), proposedAudits = new Set(auditPaths);
      let proposedGrant = grantPath, proposedApproval = approvalPath;
      if (journey) {
        if (plannedWrites + length > plan.maxApplicationWrites) return fail('WRITE_LIMIT');
        for (const path of paths) {
          if ([plan.intakePath, plan.vaultPath, 'sensitiveVaultAuditState/head'].includes(path)) { /* fixed, NOT native-owned */ }
          else if (/^publicIntakeUploadAuthorizations\/[A-Za-z0-9_-]{1,180}$/.test(path)) {
            if (proposedGrant !== null && proposedGrant !== path) return fail('GRANT_PATH'); proposedGrant = path;
          } else if (/^sensitiveDownloadApprovals\/[A-Za-z0-9_-]{1,180}$/.test(path)) {
            if (proposedApproval !== null && proposedApproval !== path) return fail('APPROVAL_PATH'); proposedApproval = path;
          } else if (/^sensitiveVaultAuditEvents\/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(path)) {
            if (auditPaths.has(path)) return fail('AUDIT_REUSE');
            proposedAudits.add(path);
          } else return fail('PATH');
          proposedPaths.add(path);
        }
        if (proposedPaths.size > plan.maxApplicationDocumentPaths || proposedAudits.size > plan.maxWrittenAuditPaths) return fail('PATH_LIMIT');
      }
      if (kind === 'INTAKE_CREATE' && (paths.length !== 1 || paths[0] !== plan.intakePath)) return fail('PATH');
      if (kind === 'ISSUER_COMMIT' && (paths.length !== 2 || !/^publicIntakeUploadAuthorizations\/[A-Za-z0-9_-]{1,180}$/.test(paths[0]) || paths[1] !== plan.intakePath)) return fail('PATH');
      const prefix = 'quarantine/newHireIntakes/' + plan.intakeId + '/payrollIdUploads/';
      if (kind === 'ISSUER_SESSION' && (paths.length !== 1 || !paths[0].startsWith(prefix) || !/^[A-Za-z0-9_-]{1,180}\.pdf$/.test(paths[0].slice(prefix.length)))) return fail('PATH');
      if (pending.size || (!journey && completed.has(kind))) return fail('DUPLICATE');
      digest(requestSha256); const id = ++sequence;
      // Only metadata and digest are persisted. Caller bodies, tokens and URLs
      // are not accepted by this schema and cannot become journal content.
      persist({version: 1, kind: 'PLANNED_' + kind, id, paths: [...paths], requestSha256});
      // Admit IDs only after the prewrite append/fsync returns. A constructed
      // reference, read or replay does not consume a dynamic-path slot.
      if (journey) {
        // IO ports may mutate caller containers. Charge the validated count,
        // never re-read paths after the prewrite append/fsync callback.
        grantPath = proposedGrant; approvalPath = proposedApproval; plannedWrites += length;
        for (const path of proposedPaths) writtenPaths.add(path);
        for (const path of proposedAudits) auditPaths.add(path);
      }
      const token = Object.freeze({}); pending.set(token, {id, kind}); return token;
    },
    after(token, responseSha256) {
      current(); const row = pending.get(token); if (!row||row.objectEvent) return fail('LATE_OR_DUPLICATE'); digest(responseSha256);
      persist({version: 1, kind: 'OBSERVED_' + row.kind, id: row.id, responseSha256});
      pending.delete(token); completed.add(row.kind);
    },
    // Journal admission is NOT object authorization, creation proof or cleanup
    // credit. A separately qualified witness must associate actual transport
    // requests/results and exact bytes/versions. No raw URL/header/body enters
    // this schema. Existing document/path/line/byte budgets are not enlarged.
    beforeObject(input) {
      current();if(!journey||pending.size||objectStage>=OBJECT_STAGES.length||types.isProxy(input))return fail('OBJECT_ORDER');
      let row;try{row=exactDocumentFlowRecord(input,['kind','authorizationId','requestSha256','sourceGeneration','sourceMetageneration']);}catch{return fail('OBJECT_SCHEMA');}
      if(row.kind!==OBJECT_STAGES[objectStage]||typeof row.authorizationId!=='string'
        ||! /^[A-Za-z0-9_-]{8,180}$/.test(row.authorizationId)
        ||grantPath!=='publicIntakeUploadAuthorizations/'+row.authorizationId)return fail('OBJECT_SCOPE');
      if(row.kind==='SESSION_POST'||row.kind==='SOURCE_PUT'){
        if(row.sourceGeneration!==null||row.sourceMetageneration!==null)return fail('OBJECT_PREVERSION');
      }else if(row.sourceGeneration!==sourceGeneration||row.sourceMetageneration!==sourceMetageneration)return fail('OBJECT_PREVERSION');
      digest(row.requestSha256);
      const source=documentFlowGrantPaths(plan,row.authorizationId),copy=row.kind==='SCAN_COPY';
      const bucket=copy?plan.scanBucket:plan.sourceBucket;
      const path=copy?scanPolicy.initialScanPath(row.authorizationId,plan.file.name):source.sourcePath;
      const id=++sequence;
      persist({version:1,kind:'PLANNED_OBJECT_'+row.kind,id,bucket,path,requestSha256:row.requestSha256,sourceGeneration:row.sourceGeneration,sourceMetageneration:row.sourceMetageneration});
      const token=Object.freeze({});pending.set(token,{id,kind:row.kind,objectEvent:true,requestSha256:row.requestSha256});plannedObjectEvents++;return token;
    },
    afterObject(token,input) {
      current();const event=pending.get(token);if(!journey||!event?.objectEvent||types.isProxy(input))return fail('OBJECT_TOKEN');
      let row;try{row=exactDocumentFlowRecord(input,['responseSha256','generation','metageneration']);}catch{return fail('OBJECT_SCHEMA');}
      digest(row.responseSha256);
      if(event.kind==='SESSION_POST'){
        if(row.generation!==null||row.metageneration!==null)return fail('SESSION_NOT_CREATION');
      }else{
        for(const value of [row.generation,row.metageneration])if(typeof value!=='string'||! /^[1-9][0-9]{0,39}$/.test(value))return fail('OBJECT_VERSION');
        if(event.kind==='SOURCE_METADATA'&&(row.generation!==sourceGeneration||BigInt(row.metageneration)<=BigInt(sourceMetageneration)))return fail('OBJECT_VERSION');
      }
      persist({version:1,kind:'OBSERVED_OBJECT_'+event.kind,id:event.id,responseSha256:row.responseSha256,generation:row.generation,metageneration:row.metageneration});
      if(event.kind==='SESSION_POST')sessionEvidence=Object.freeze({requestSha256:event.requestSha256,responseSha256:row.responseSha256});
      if(event.kind==='SOURCE_PUT'||event.kind==='SOURCE_METADATA'){sourceGeneration=row.generation;sourceMetageneration=row.metageneration;}
      pending.delete(token);objectStage++;
    },
    // Fixed digest-only association already observed by THIS journal. No raw
    // session URI, ownership grant, extra event, write, or cleanup authority.
    sessionAssociation(){current();if(!journey||!sessionEvidence)return fail('SESSION_UNOBSERVED');return sessionEvidence;},
    fail() {return fail('OPERATION_UNCERTAIN');},
    close() {
      if (closed) return; closeRequested = true; if (busy) return fail('BUSY_CLOSE'); closed = true;
      if (pending.size) {unsafe = true; primary ??= 'PENDING_CLOSE'; failures.push('PENDING_CLOSE');}
      closeOwned(); if (unsafe) throw error();
    },
    diagnostic() {return Object.freeze({used, closed, unsafe, busy, bytes, lines, pending: pending.size,
      plannedWrites, plannedDocumentPaths: writtenPaths.size, plannedAuditPaths: auditPaths.size,
      plannedObjectEvents,observedObjectEvents:objectStage,maxObjectEvents:4,maxObjectPaths:2,
      primary, closeAttempts, ownsDescriptor: fd !== undefined, closureFailures: Object.freeze([...closureFailures]),
      failures: Object.freeze([...failures]), executionReady: false, durabilityQualified: false, nativeQualified: false, ownershipCredit: false, cleanupReady: false});}
  });
}
