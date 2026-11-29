'use strict';

const RECEIPT_COLLECTION='privilegedFactorRecoveryAcceptedDeliveryReceipts';
const RECEIPT_SCHEMA='P9_RECOVERY_TRANSPORT_ACCEPTED_RECEIPT_V1';
const {MAX_ATTEMPTS}=require('./privileged-factor-recovery-transport-identity');
function deny(){const e=new Error('Privileged factor recovery accepted receipt evidence denied.');e.code='permission-denied';throw e;}
function exact(v,n){if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join('|')!==[...n].sort().join('|'))deny();return v;}
function hex(v){if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))deny();return v;}
function epoch(v){if(!Number.isSafeInteger(v)||v<1)deny();return v;}
function validatePrivilegedFactorRecoveryAcceptedReceipt(value){exact(value,['schemaVersion','deliveryIdempotencyKey','requestId','attempt','status','providerRef','acceptedAt']);
  if(value.schemaVersion!==RECEIPT_SCHEMA||value.status!=='accepted'||!Number.isSafeInteger(value.attempt)||value.attempt<1||value.attempt>MAX_ATTEMPTS)deny();
  hex(value.deliveryIdempotencyKey);hex(value.requestId);hex(value.providerRef);epoch(value.acceptedAt);return value;}

module.exports={RECEIPT_COLLECTION,RECEIPT_SCHEMA,validatePrivilegedFactorRecoveryAcceptedReceipt};
