'use strict';
const CONTENT_SCHEMA='P9_RECOVERY_NOTIFICATION_CONTENT_V1';
const EXPECTED_TEMPLATE=Object.freeze({ROTATION_COMPLETED:'RECOVERY_CODE_ROTATED',RECOVERY_STARTED:'RECOVERY_STARTED',
  RECOVERY_RESET_CONFIRMED:'RECOVERY_RESET_CONFIRMED'});
const COPY=Object.freeze({
  RECOVERY_CODE_ROTATED:Object.freeze({title:'Recovery codes changed',subject:'Your recovery codes were changed. Review account security if this was unexpected.',security:'Recovery codes were changed for a privileged account. Follow the approved security review process.'}),
  RECOVERY_STARTED:Object.freeze({title:'Account recovery started',subject:'Account recovery has started. Follow the approved recovery process.',security:'Recovery started for a privileged account. Follow the approved security review process.'}),
  RECOVERY_RESET_CONFIRMED:Object.freeze({title:'Recovery reset confirmed',subject:'The recovery reset was confirmed. New multi-factor enrollment is required.',security:'A privileged account recovery reset was confirmed. Follow the approved security review process.'})});
function deny(){const e=new Error('Privileged factor recovery notification content denied.');e.code='permission-denied';throw e;}
function exact(v,n){if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join('|')!==[...n].sort().join('|'))deny();return v;}
function renderPrivilegedFactorRecoveryNotificationContent(value){exact(value,['eventType','templateId','audience']);
  const copy=COPY[value.templateId];if(!copy||EXPECTED_TEMPLATE[value.eventType]!==value.templateId
    ||!['subject','security','subject-security'].includes(value.audience))deny();const security=value.audience!=='subject';
  return Object.freeze({schemaVersion:CONTENT_SCHEMA,templateId:value.templateId,audience:value.audience,title:copy.title,
    body:security?copy.security:copy.subject});}
module.exports={CONTENT_SCHEMA,EXPECTED_TEMPLATE,renderPrivilegedFactorRecoveryNotificationContent};
