'use strict';

const { normalizeLinkedFieldRequest } = require('./linked-field-request-contract');
const { decideLinkedProjectAccess } = require('./linked-project-policy');
const { verifyLinkedFieldSubmissionBinding } = require('./linked-field-submission-binding');

// Unwired, internal-only helper. Invoke inside every transaction attempt with a
// trusted reader closed over that transaction. No default reader or writer,
// client facts, cached decision, list/search, database SDK or endpoint wiring.
// A caller-supplied function is NOT itself proof of trusted/fresh evidence.
function createLinkedFieldAuthorization({ normalizeFormPayload, readTrustedFacts } = {}) {
  return async function authorize(body, serverActorUid) {
    const deny = () => Object.freeze({ allowed: false, code: 'LINKED_FIELD_AUTHORIZATION_DENIED' });
    try {
      if (typeof normalizeFormPayload !== 'function' || typeof readTrustedFacts !== 'function') return deny();
      const normalized = normalizeLinkedFieldRequest(body, serverActorUid, normalizeFormPayload);
      if (normalized.allowed !== true) return deny();
      const { request, requestFingerprint } = normalized;
      const facts = await readTrustedFacts(Object.freeze({ actorUid: request.actorUid,
        projectId: request.projectId, formType: request.formType }));
      // Require exact request binding even if an injected reader returns otherwise
      // valid facts for another project/form/actor. Pure policy rechecks identity.
      if (facts?.request?.projectId !== request.projectId
        || facts.request.action !== 'employee-field-form-create'
        || facts.request.formKey !== request.formType) return deny();
      const decision = decideLinkedProjectAccess(facts);
      const verified = verifyLinkedFieldSubmissionBinding(decision, facts, request.actorUid);
      if (verified.allowed !== true || verified.binding.projectId !== request.projectId
        || verified.binding.formKey !== request.formType
        || verified.binding.action !== 'employee-field-form-create') return deny();
      return Object.freeze({ allowed: true, code: 'LINKED_FIELD_AUTHORIZED',
        request, requestFingerprint, binding: verified.binding });
    } catch { return deny(); }
  };
}

module.exports = { createLinkedFieldAuthorization };
