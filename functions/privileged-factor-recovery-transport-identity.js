'use strict';

const crypto=require('node:crypto');
const JOB_SCHEMA='P9_RECOVERY_DELIVERY_JOB_V1';
const REQUEST_SCHEMA='P9_RECOVERY_TRANSPORT_REQUEST_V1';
const MAX_ATTEMPTS=3;
function deny(){const e=new Error('Privileged factor recovery transport identity denied.');e.code='permission-denied';throw e;}
function hex(v){if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))deny();return v;}
function hash(tuple){return crypto.createHash('sha256').update(JSON.stringify(tuple),'utf8').digest('hex');}
function derivePrivilegedFactorRecoveryDeliveryJobId(envelopeId){return hash([JOB_SCHEMA,hex(envelopeId)]);}
function derivePrivilegedFactorRecoveryDeliveryIdempotencyKey(envelope){return hash([REQUEST_SCHEMA,'delivery',envelope.schemaVersion,envelope.envelopeId,
  envelope.eventSchemaVersion,envelope.eventId,envelope.eventType,envelope.notificationSchemaVersion,envelope.notificationId,
  envelope.routeSetSchemaVersion,envelope.routeSetId,envelope.routeCount,envelope.routeSchemaVersion,envelope.routeBindingId,
  envelope.routeKind,envelope.routeRef,envelope.contentSchemaVersion,envelope.templateId,envelope.title,envelope.body,
  JOB_SCHEMA,derivePrivilegedFactorRecoveryDeliveryJobId(envelope.envelopeId)]);}
function derivePrivilegedFactorRecoveryRequestId(key,job){return hash([REQUEST_SCHEMA,'attempt',hex(key),job.schemaVersion,job.jobId,job.attempts,
  job.leaseTokenHash,job.leaseStartedAt,job.leaseExpiresAt]);}

module.exports={JOB_SCHEMA,REQUEST_SCHEMA,MAX_ATTEMPTS,derivePrivilegedFactorRecoveryDeliveryJobId,
  derivePrivilegedFactorRecoveryDeliveryIdempotencyKey,derivePrivilegedFactorRecoveryRequestId};
