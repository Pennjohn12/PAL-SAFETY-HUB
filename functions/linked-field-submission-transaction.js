'use strict';

const {createHash} = require('node:crypto');
const {normalizeLinkedFieldRequest} = require('./linked-field-request-contract');
const {normalizeFieldFormPayload} = require('./linked-field-form-payload');
const {createLinkedFieldProductionReadBinding} = require('./linked-field-production-read-binding');
const {normalizeLinkedFieldProject} = require('./linked-field-project-normalizer');
const {inspectionAttestation} = require('./linked-field-completion-policy');
const VERSION = 'linked-field-submission-v1';
const deny = () => { throw new Error('LINKED_FIELD_SUBMISSION_DENIED'); };
const hash = value => createHash('sha256').update(JSON.stringify(value),'utf8').digest('hex');
function exact(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
      || ![Object.prototype,null].includes(Object.getPrototypeOf(value))
      || Reflect.ownKeys(value).length !== keys.length) return deny();
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value,key);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor,'value')) return deny();
  }
  return value;
}
function canonical(value) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number' && Number.isFinite(value)) return JSON.stringify(value);
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype || Reflect.ownKeys(value).length !== value.length+1) return deny();
    return '['+Array.from({length:value.length},(_,i)=>{
      const d=Object.getOwnPropertyDescriptor(value,String(i));
      if (!d?.enumerable || !Object.hasOwn(d,'value')) return deny();
      return canonical(d.value);
    }).join(',')+']';
  }
  if (!value || typeof value !== 'object' || ![Object.prototype,null].includes(Object.getPrototypeOf(value))) return deny();
  const keys=Reflect.ownKeys(value);
  if (keys.some(key=>typeof key !== 'string')) return deny();
  return '{'+keys.sort().map(key=>{
    const d=Object.getOwnPropertyDescriptor(value,key);
    if (!d?.enumerable || !Object.hasOwn(d,'value')) return deny();
    return JSON.stringify(key)+':'+canonical(d.value);
  }).join(',')+'}';
}
function completionFor(request, intent, reviewInspection) {
  if (!['draft','final','incident-report'].includes(intent)) return deny();
  if (request.formType === 'incident-report') {
    if (intent !== 'incident-report') return deny();
    if (!request.boundedFormPayload.incident_description?.trim()) return deny();
    // Initial reporters cannot submit a purported EHS/reviewer signoff. The
    // source form contains these fields, but there is no trusted review action
    // here. Permit normal empty UI controls, not a fabricated approval trail.
    for (const key of ['reviewed_by','reviewed_date','ehs_signature','ehs_date']) {
      if (Object.hasOwn(request.boundedFormPayload,key)
          && request.boundedFormPayload[key].trim() !== '') return deny();
    }
    return Object.freeze({policyVersion:'incident-needs-review-v1',state:'needs-review'});
  }
  if (intent === 'draft') return Object.freeze({policyVersion:'inspection-draft-v1',state:'draft'});
  if (intent !== 'final' || typeof reviewInspection !== 'function') return deny();
  // Trusted synchronous per-form policy, NOT an HTML-required flag or client
  // complete=true. Production binding fixes the owner-approved minimum policy.
  const result=exact(reviewInspection(request.formType,request.boundedFormPayload),['policyVersion','complete','hasDefects']);
  if (typeof result.policyVersion !== 'string' || !/^[A-Za-z0-9:_-]{1,80}(?![\s\S])/.test(result.policyVersion)
      || result.complete !== true || typeof result.hasDefects !== 'boolean') return deny();
  return Object.freeze({policyVersion:result.policyVersion,state:result.hasDefects?'completed-with-defects':'completed'});
}
function operationId(actorUid, key) { return hash([VERSION,'operation',actorUid,key]); }

// UNWIRED transaction adapter. No SDK/default identity, endpoint, schema migration
// or retention action. Only trusted server code chooses intent and injects timestamp
// providers/completion policy. Current policy bytes require fresh runtime
// qualification; namespaces/rules/client activation remain separately gated.
function createLinkedFieldSubmissionTransaction({db,authApi,reviewInspection,serverTimestamp,readTimestamp}={}) {
  if (!db || typeof db.runTransaction !== 'function' || typeof serverTimestamp !== 'function'
      || typeof readTimestamp !== 'function') return deny();
  const reader=createLinkedFieldProductionReadBinding({db,authApi,normalizeProject:normalizeLinkedFieldProject});
  async function execute(body,serverActorUid,intent,readOnly) {
    try {
      const preflight=normalizeLinkedFieldRequest(body,serverActorUid,normalizeFieldFormPayload);
      if (!preflight.allowed) return deny();
      completionFor(preflight.request,intent,reviewInspection);
      // Copy/freeze the exact normalized body before any asynchronous boundary.
      const request=preflight.request;
      const normalizedBody=Object.freeze({projectId:request.projectId,formType:request.formType,
        boundedFormPayload:request.boundedFormPayload,correlationId:request.correlationId,idempotencyKey:request.idempotencyKey});
      const id=operationId(serverActorUid,request.idempotencyKey), submissionId='s_'+id;
      const refs={submission:db.doc('projects/'+request.projectId+'/fieldForms/'+submissionId),
        operation:db.doc('employeeFieldSubmissionOperations/'+id),audit:db.doc('employeeFieldSubmissionAudits/'+id)};
      return await db.runTransaction(async tx=>{
        // Always reauthorize inside EACH retry, including completed replay.
        const authorized=await reader.authorizeInTransaction(tx,normalizedBody,serverActorUid);
        if (authorized.allowed !== true || authorized.requestFingerprint !== preflight.requestFingerprint) return deny();
        const completion=completionFor(request,intent,reviewInspection);
        const fingerprint=hash([VERSION,preflight.requestFingerprint,intent,completion]);
        const binding=authorized.binding;
        const result=Object.freeze({status:completion.state,submissionId,correlationId:request.correlationId});
        const common={schemaVersion:VERSION,operationId:id,requestFingerprint:fingerprint,correlationId:request.correlationId};
        const attestation=intent === 'final' ? inspectionAttestation(request.formType,request.boundedFormPayload) : null;
        const deterministic={
          submission:{...common,binding,formType:request.formType,completion,payload:request.boundedFormPayload},
          operation:{...common,binding,completion,result},
          audit:{...common,event:'field-submission-created',result:completion.state,completionPolicyVersion:completion.policyVersion,
            actorHash:hash([VERSION,'actor',serverActorUid]),employeeHash:hash([VERSION,'employee',binding.employeeId]),
            projectHash:hash([VERSION,'project',binding.projectId]),bindingHash:hash(binding),submissionId}
        };
        if (attestation) deterministic.submission.attestation={...attestation,actorUid:serverActorUid,timeSource:'submission.createdAt'};
        const snapshots=await Promise.all(Object.values(refs).map(ref=>tx.get(ref)));
        if (snapshots.some(s=>!s || typeof s.exists !== 'boolean')) return deny();
        if (snapshots.some(s=>s.exists)) {
          if (!snapshots.every(s=>s.exists && typeof s.data === 'function')) return deny();
          let timestamp;
          for (const [i,name] of Object.keys(refs).entries()) {
            const expected=deterministic[name],stored=exact(snapshots[i].data(),[...Object.keys(expected),'createdAt']);
            const parts=exact(readTimestamp(stored.createdAt),['seconds','nanoseconds']);
            if (!Number.isSafeInteger(parts.seconds) || parts.seconds < 0 || parts.seconds > 253402300799
                || !Number.isInteger(parts.nanoseconds) || parts.nanoseconds < 0 || parts.nanoseconds > 999999999) return deny();
            const stamp=canonical(parts);
            if (timestamp !== undefined && timestamp !== stamp) return deny();
            timestamp=stamp;
            const {createdAt,...data}=stored;
            if (canonical(data) !== canonical(expected)) return deny();
          }
          return result; // No writes, audit recreation or stale result shortcut.
        }
        // Reconciliation is confirmation of an ALREADY committed exact receipt
        // trio, never a submission retry. Missing/partial/mismatched receipts
        // all deny without revealing which row was absent or creating anything.
        if (readOnly) return deny();
        const createdAt=serverTimestamp();
        if (!createdAt || typeof createdAt !== 'object' || Array.isArray(createdAt) || typeof tx.create !== 'function') return deny();
        for (const name of Object.keys(refs)) tx.create(refs[name],{...deterministic[name],createdAt});
        return result;
      },{maxAttempts:3});
    } catch { throw new Error('LINKED_FIELD_SUBMISSION_DENIED'); }
  }
  return Object.freeze({
    submit:(body,serverActorUid,intent)=>execute(body,serverActorUid,intent,false),
    reconcile:(body,serverActorUid,intent)=>execute(body,serverActorUid,intent,true)
  });
}

module.exports={createLinkedFieldSubmissionTransaction};
