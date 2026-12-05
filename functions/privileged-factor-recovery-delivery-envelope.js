'use strict';

const crypto=require('node:crypto');
const {validatePrivilegedFactorRecoverySecurityEvent}=require('./privileged-factor-recovery-security-event');
const {NOTIFICATION_SCHEMA,createPrivilegedFactorRecoveryNotificationPolicy}=require('./privileged-factor-recovery-notification-policy');
const {ROUTE_SCHEMA,ROUTE_SET_SCHEMA}=require('./privileged-factor-recovery-route-policy');
const {EXPECTED_TEMPLATE,renderPrivilegedFactorRecoveryNotificationContent}=
  require('./privileged-factor-recovery-notification-content');
const ENVELOPE_SCHEMA='P9_RECOVERY_PENDING_DELIVERY_V1';
function deny(){const e=new Error('Privileged factor recovery delivery envelope denied.');e.code='permission-denied';throw e;}
function exact(v,n){if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join('|')!==[...n].sort().join('|'))deny();return v;}
function hex(v){if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))deny();return v;}
function uid(v){if(typeof v!=='string'||!/^[A-Za-z0-9:_-]{1,128}$/.test(v))deny();return v;}
function order(a,b){return a<b?-1:a>b?1:0;}
function canonicalEvent(value){if(!value||typeof value!=='object'||Array.isArray(value)||!Object.hasOwn(EXPECTED_TEMPLATE,value.eventType))deny();
  const expected=value.eventType==='ROTATION_COMPLETED'
    ?{eventType:value.eventType,subjectUid:value.subjectUid,generation:value.generation,createdAt:value.createdAt}
    :{eventType:value.eventType,operationId:value.operationId,subjectUid:value.subjectUid,action:value.action,createdAt:value.createdAt};
  return validatePrivilegedFactorRecoverySecurityEvent(value,expected);
}
function hash(tuple){return crypto.createHash('sha256').update(JSON.stringify(tuple),'utf8').digest('hex');}
function notificationId(eventId,recipientUid,audience,templateId){return hash(
  [NOTIFICATION_SCHEMA,eventId,recipientUid,audience,templateId]);}
function routeBindingId(row){return hash([ROUTE_SCHEMA,row.notificationId,row.recipientUid,row.audience,row.routeKind,row.routeRef]);}
function routeSetId(value){return hash([value.schemaVersion,value.eventId,value.subjectRecipientUid,value.securityRecipientUids,
  value.routeCount,value.bindings.map(row=>[row.schemaVersion,row.routeBindingId,row.notificationId,row.eventId,row.recipientUid,row.audience,
    row.routeKind,row.routeRef])]);}
function validateRoutes(value,event){exact(value,['schemaVersion','routeSetId','eventId','subjectRecipientUid','securityRecipientUids','routeCount','bindings']);
  if(value.schemaVersion!==ROUTE_SET_SCHEMA||hex(value.routeSetId)!==routeSetId(value)||value.eventId!==event.eventId
    ||value.subjectRecipientUid!==event.subjectUid||!Number.isSafeInteger(value.routeCount)||value.routeCount<1||value.routeCount>9
    ||!Array.isArray(value.securityRecipientUids)||event.eventType!=='ROTATION_COMPLETED'&&value.securityRecipientUids.includes(event.subjectUid)
    ||!Array.isArray(value.bindings)||value.bindings.length!==value.routeCount)deny();
  const expected=createPrivilegedFactorRecoveryNotificationPolicy({securityRecipientUids:value.securityRecipientUids}).createPlan(event);
  if(expected.length!==value.routeCount)deny();const result=[];for(let index=0;index<value.bindings.length;index++){const row=exact(value.bindings[index],
      ['schemaVersion','routeBindingId','notificationId','eventId','recipientUid','audience','routeKind','routeRef']),plan=expected[index];
    uid(row.recipientUid);hex(row.routeRef);hex(row.notificationId);hex(row.routeBindingId);if(index&&order(value.bindings[index-1].recipientUid,row.recipientUid)>=0)deny();
    const expectedKind=plan.audience==='subject'?'PAL_ACCOUNT_SECURITY':'PAL_SECURITY_OPERATIONS';
    if(row.schemaVersion!==ROUTE_SCHEMA||row.eventId!==event.eventId||row.notificationId!==plan.notificationId
      ||row.recipientUid!==plan.recipientUid||row.audience!==plan.audience||row.routeKind!==expectedKind||row.routeBindingId!==routeBindingId(row))deny();
    result.push(Object.freeze({...row}));}return Object.freeze({routeSetId:value.routeSetId,routeCount:value.routeCount,bindings:Object.freeze(result)});
}
function envelopeId(row){return hash([row.schemaVersion,row.eventSchemaVersion,row.eventId,row.eventType,row.notificationSchemaVersion,
  row.notificationId,row.routeSetSchemaVersion,row.routeSetId,row.routeCount,row.routeSchemaVersion,row.routeBindingId,row.recipientUid,row.audience,row.routeKind,row.routeRef,
  row.contentSchemaVersion,row.templateId,row.title,row.body,row.status,row.createdAt]);}
function validatePrivilegedFactorRecoveryDeliveryEnvelopes(value,eventValue){const event=canonicalEvent(eventValue);
  if(!Array.isArray(value)||value.length<1||value.length>9)deny();let subjectCount=0,securityCount=0,setId=null;const result=[];
  for(let index=0;index<value.length;index++){const row=exact(value[index],['envelopeId','schemaVersion','eventSchemaVersion','eventId','eventType',
      'notificationSchemaVersion','notificationId','routeSetSchemaVersion','routeSetId','routeCount','routeSchemaVersion','routeBindingId',
      'recipientUid','audience','routeKind','routeRef','contentSchemaVersion','templateId','title','body','status','createdAt']);uid(row.recipientUid);
    for(const field of ['envelopeId','notificationId','routeSetId','routeBindingId','routeRef'])hex(row[field]);
    if(index&&order(value[index-1].recipientUid,row.recipientUid)>=0)deny();const isSubject=row.recipientUid===event.subjectUid,
      expectedAudience=isSubject?(row.audience==='subject-security'&&event.eventType==='ROTATION_COMPLETED'?'subject-security':'subject'):'security',
      expectedKind=expectedAudience==='subject'?'PAL_ACCOUNT_SECURITY':'PAL_SECURITY_OPERATIONS',templateId=EXPECTED_TEMPLATE[event.eventType],content=
      renderPrivilegedFactorRecoveryNotificationContent({eventType:event.eventType,templateId,audience:row.audience});
    if(row.schemaVersion!==ENVELOPE_SCHEMA||row.eventSchemaVersion!==event.schemaVersion||row.eventId!==event.eventId||row.eventType!==event.eventType
      ||row.notificationSchemaVersion!==NOTIFICATION_SCHEMA||row.notificationId!==notificationId(event.eventId,row.recipientUid,row.audience,templateId)
      ||row.routeSetSchemaVersion!==ROUTE_SET_SCHEMA||row.routeCount!==value.length||row.routeSchemaVersion!==ROUTE_SCHEMA
      ||row.audience!==expectedAudience||row.routeKind!==expectedKind||row.routeBindingId!==routeBindingId(row)
      ||row.contentSchemaVersion!==content.schemaVersion||row.templateId!==content.templateId||row.title!==content.title||row.body!==content.body
      ||row.status!=='pending'||row.createdAt!==event.createdAt||row.envelopeId!==envelopeId(row))deny();
    if(setId===null)setId=row.routeSetId;else if(row.routeSetId!==setId)deny();if(isSubject)subjectCount++;if(row.audience!=='subject')securityCount++;
    result.push(Object.freeze({...row}));}
  if(subjectCount!==1||securityCount<1)deny();return Object.freeze(result);
}
function createPrivilegedFactorRecoveryDeliveryEnvelopeComposer(config){exact(config,['routePolicy']);const {routePolicy}=config;
  exact(routePolicy,['resolve']);if(typeof routePolicy.resolve!=='function')deny();return Object.freeze({compose:async(...args)=>{if(args.length!==1)deny();
    try{const event=canonicalEvent(args[0]),templateId=EXPECTED_TEMPLATE[event.eventType],routeSet=
      validateRoutes(await routePolicy.resolve(event),event),pending=[];for(const binding of routeSet.bindings){const content=
        renderPrivilegedFactorRecoveryNotificationContent({eventType:event.eventType,templateId,audience:binding.audience}),row={
          schemaVersion:ENVELOPE_SCHEMA,eventSchemaVersion:event.schemaVersion,eventId:event.eventId,eventType:event.eventType,
          notificationSchemaVersion:NOTIFICATION_SCHEMA,notificationId:binding.notificationId,routeSetSchemaVersion:ROUTE_SET_SCHEMA,
          routeSetId:routeSet.routeSetId,routeCount:routeSet.routeCount,routeSchemaVersion:ROUTE_SCHEMA,
          routeBindingId:binding.routeBindingId,recipientUid:binding.recipientUid,audience:binding.audience,routeKind:binding.routeKind,
          routeRef:binding.routeRef,contentSchemaVersion:content.schemaVersion,templateId:content.templateId,title:content.title,body:content.body,
          status:'pending',createdAt:event.createdAt};pending.push(Object.freeze({envelopeId:envelopeId(row),...row}));}
      return validatePrivilegedFactorRecoveryDeliveryEnvelopes(pending,event);}catch{deny();}}});}

module.exports={ENVELOPE_SCHEMA,createPrivilegedFactorRecoveryDeliveryEnvelopeComposer,
  validatePrivilegedFactorRecoveryDeliveryEnvelopes};
