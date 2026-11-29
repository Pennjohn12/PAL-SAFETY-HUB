'use strict';

const admin = require('./firebase-admin-compat');
const { onCall, HttpsError } = require('firebase-functions/v2/https');
const { defineString } = require('firebase-functions/params');
const { createEmployeeLinkProductionBinding } = require('./employee-link-production-binding');
const { createEmployeeLinkService } = require('./employee-link-service');
const { createEndpointHandlers } = require('./endpoint-handlers');
const { safeCallableError } = require('./callable-error');
const { createGuardedDispatch } = require('./guarded-dispatch');

if (!admin.apps.length) admin.initializeApp();
const EMPLOYEE_LINK_SERVICE_ACCOUNT = defineString('PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT');
const EMPLOYEE_LINK_ACTIVATION_MODE = defineString('PAL_EMPLOYEE_LINK_ACTIVATION_MODE');
const dependencies = createEmployeeLinkProductionBinding({ admin });
const service = createEmployeeLinkService(dependencies);
const handlers = createEndpointHandlers({ service,
  requirePrivilegedActor: dependencies.privilegedAuth.requirePrivilegedActor,
  requireAdminAuthority: dependencies.privilegedAuth.requireAdminAuthority,
  requireFreshMfa: dependencies.privilegedAuth.requireFreshMfa,
  requireDifferentApprover: dependencies.requireDifferentApprover });
const dispatch = createGuardedDispatch({ handlers, readActivationMode: () => EMPLOYEE_LINK_ACTIVATION_MODE.value() });
function callable(name) {
  return onCall({ region: 'us-central1', timeoutSeconds: 30, memory: '256MiB',
    minInstances: 0, maxInstances: 1, concurrency: 1, cpu: 1,
    serviceAccount: EMPLOYEE_LINK_SERVICE_ACCOUNT }, async request => {
    try { return await dispatch(name, request); }
    catch (error) {
      const safe = safeCallableError(error);
      throw new HttpsError(safe.code, safe.message);
    }
  });
}

exports.createEmployeeLinkPendingV1 = callable('createEmployeeLinkPendingV1');
exports.approveEmployeeLinkV1 = callable('approveEmployeeLinkV1');
exports.revokeEmployeeLinkV1 = callable('revokeEmployeeLinkV1');
exports.relinkEmployeeIdentityV1 = callable('relinkEmployeeIdentityV1');
exports.resumeMyEmployeeLinkOperationV1 = callable('resumeMyEmployeeLinkOperationV1');
exports.getMyLinkedEmployeeCenterV2 = callable('getMyLinkedEmployeeCenterV2');
exports.submitLinkedEmployeeFieldFormV2 = callable('submitLinkedEmployeeFieldFormV2');
