'use strict';

const LIFECYCLE = Object.freeze({ createEmployeeLinkPendingV1: 'createPending',
  approveEmployeeLinkV1: 'approve', revokeEmployeeLinkV1: 'revoke', relinkEmployeeIdentityV1: 'relink' });
const RECOVERY_ACTIONS = new Set(['create-pending', 'approve', 'revoke', 'relink']);

function denied(message) { const error = new Error(message); error.code = 'failed-precondition'; throw error; }

function createEndpointHandlers({ service, readEmployeeCenter, submitFieldForm, requireFreshMfa,
  requireDifferentApprover, requireAdminAuthority, requirePrivilegedActor, authorizeProject }) {
  if (!service) throw new Error('Employee-link service is required.');
  const handlers = {};
  for (const [exportName, method] of Object.entries(LIFECYCLE)) handlers[exportName] = async request => {
    if (method === 'createPending') {
      if (typeof requirePrivilegedActor !== 'function') denied('Current privileged authority is required.');
      await requirePrivilegedActor(request);
    } else {
      if (typeof requireAdminAuthority !== 'function') denied('Current Admin authority is required.');
      await requireAdminAuthority(request);
      if (typeof requireFreshMfa !== 'function') denied('Package 9 fresh MFA is required.');
      await requireFreshMfa(request);
    }
    if (method === 'approve') {
      if (typeof requireDifferentApprover !== 'function') denied('Different creator and approver are required.');
      await requireDifferentApprover(request, 'direct-approve');
    }
    return service[method]({ auth: request.auth }, request.data);
  };
  handlers.resumeMyEmployeeLinkOperationV1 = async request => {
    const action = request?.data?.action;
    if (!RECOVERY_ACTIONS.has(action)) denied('Recovery action is invalid.');
    if (action === 'create-pending') {
      if (typeof requirePrivilegedActor !== 'function') denied('Current privileged authority is required.');
      await requirePrivilegedActor(request);
    } else {
      if (typeof requireAdminAuthority !== 'function') denied('Current Admin authority is required.');
      await requireAdminAuthority(request);
      if (typeof requireFreshMfa !== 'function') denied('Package 9 fresh MFA is required.');
      await requireFreshMfa(request);
      if (action === 'approve') {
        if (typeof requireDifferentApprover !== 'function') denied('Different creator and approver are required.');
        await requireDifferentApprover(request, 'approve-recovery');
      }
    }
    return service.resumeStatus({ auth: request.auth }, request.data);
  };
  handlers.getMyLinkedEmployeeCenterV2 = request => {
    if (typeof readEmployeeCenter !== 'function') denied('Linked Employee Center is not enabled.');
    return readEmployeeCenter(request);
  };
  handlers.submitLinkedEmployeeFieldFormV2 = async request => {
    if (typeof authorizeProject !== 'function') denied('Package 10 project authorization is required.');
    const projectDecision = await authorizeProject(request);
    if (projectDecision?.allowed !== true) denied('Project authorization denied.');
    if (typeof submitFieldForm !== 'function') denied('Linked field submission is not enabled.');
    return submitFieldForm(request, projectDecision);
  };
  return Object.freeze(handlers);
}

module.exports = { LIFECYCLE, createEndpointHandlers };
