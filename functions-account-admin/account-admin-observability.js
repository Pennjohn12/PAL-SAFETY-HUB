'use strict';

const crypto = require('node:crypto');

const CALLABLE_BY_ACTION = Object.freeze({
  'assign-role': 'assignUserRoleV1', disable: 'disableUserAccountV1',
  reenable: 'reenableUserAccountV1', recovery: 'getMyPendingAccountOperationV1'
});
const STAGES = new Set(['authorize', 'prepare', 'auth-update', 'token-revoke', 'finish', 'recovery']);
const PREPARE_SUBSTAGES = new Set(['prepare-existing-operation', 'prepare-target-auth',
  'prepare-transaction-read', 'prepare-policy', 'prepare-commit']);
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function createContext(action) {
  if (!CALLABLE_BY_ACTION[action]) throw new Error('Invalid account observability action.');
  return { action, callable: CALLABLE_BY_ACTION[action], stage: 'authorize', substage: 'unreported',
    correlationId: crypto.randomUUID() };
}

function setStage(context, stage) {
  if (!STAGES.has(stage)) throw new Error('Invalid account observability stage.');
  context.stage = stage;
  if (stage !== 'prepare') context.substage = 'unreported';
}

function setPrepareSubstage(context, substage) {
  if (context?.stage !== 'prepare' || !PREPARE_SUBSTAGES.has(substage)) {
    throw new Error('Invalid account observability prepare substage.');
  }
  context.substage = substage;
}

function safeDetails(error, context) {
  return {
    callable: CALLABLE_BY_ACTION[context?.action] || 'unknown',
    action: CALLABLE_BY_ACTION[context?.action] ? context.action : 'unknown',
    stage: STAGES.has(context?.stage) ? context.stage : 'unknown',
    substage: context?.stage === 'prepare' && PREPARE_SUBSTAGES.has(context?.substage)
      ? context.substage : 'unreported',
    correlationId: UUID_V4.test(String(context?.correlationId || '')) ? context.correlationId : 'unknown',
    code: String(error?.code || 'unknown').replace(/[^A-Za-z0-9_.-]/g, '').slice(0, 80) || 'unknown'
  };
}

function isExpectedPreconditionMessage(value) {
  const message = String(value || '');
  return /required|invalid|unsupported|mismatch|self|final active|not active|not disabled|re-enable/i.test(message)
    || message === 'Target Auth account must be verified and active.'
    || message === 'Target Auth account is not verified and active.';
}

module.exports = { CALLABLE_BY_ACTION, STAGES, PREPARE_SUBSTAGES, UUID_V4, createContext, setStage,
  setPrepareSubstage, safeDetails, isExpectedPreconditionMessage };
