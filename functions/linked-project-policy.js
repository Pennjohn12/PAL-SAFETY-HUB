'use strict';

const { decideLinkedIdentityAccess } = require('./employee-link-policy');
const ID = /^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const UID = /^[A-Za-z0-9_:-]{1,128}(?![\s\S])/;
const FORM_KEYS = new Set(['harness-checklist', 'scissor-lift-inspection',
  'scaffold-checklist', 'incident-report', 'decon-setup-checklist',
  'ppe-inspection-checklist', 'respirator-checklist', 'demolition-safety-checklist']);

function exact(value, keys) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === keys.length
    && keys.every(key => Object.hasOwn(value, key));
}
function uidList(value) {
  return Array.isArray(value) && value.length <= 500
    && Array.from(value).every(uid => typeof uid === 'string' && UID.test(uid))
    && new Set(value).size === value.length;
}

// Unwired policy. All facts must be assembled by a trusted backend reader.
// A submission transaction must re-read these facts before committing a write.
// UID membership must be protected from client writes before activation.
// project.active is a normalized server fact, not a new stored status field.
function decideLinkedProjectAccess(input) {
  const deny = code => Object.freeze({ allowed: false, code });
  try {
    if (!exact(input, ['request', 'identityFacts', 'project'])) return deny('INVALID_PROJECT_FACTS');
    const { request, identityFacts, project } = input;
    if (!exact(request, ['projectId', 'action', 'formKey'])
        || typeof request.projectId !== 'string' || !ID.test(request.projectId)
        || !['project-get', 'employee-field-form-create'].includes(request.action)
        || (request.action === 'project-get' ? request.formKey !== null : !FORM_KEYS.has(request.formKey))) {
      return deny('INVALID_PROJECT_REQUEST');
    }
    if (!exact(project, ['id', 'active', 'memberUids', 'foremanUids'])
        || project.id !== request.projectId || project.active !== true
        || !uidList(project.memberUids) || !uidList(project.foremanUids)) {
      return deny('PROJECT_NOT_ACTIVE_OR_EXACT');
    }
    const decision = decideLinkedIdentityAccess(identityFacts);
    if (decision.allowed !== true) return deny('LINKED_IDENTITY_DENIED');
    const identity = decision.linkedIdentity;
    if (!project.memberUids.includes(identity.authUid)
        && !project.foremanUids.includes(identity.authUid)) return deny('PROJECT_NOT_ASSIGNED');
    return Object.freeze({ allowed: true, code: 'LINKED_PROJECT_ALLOWED',
      binding: Object.freeze({ projectId: project.id, authUid: identity.authUid,
        employeeId: identity.employeeId, linkVersion: identity.linkVersion,
        action: request.action, formKey: request.formKey }) });
  } catch {
    return deny('INVALID_PROJECT_FACTS');
  }
}

module.exports = { decideLinkedProjectAccess };
