'use strict';

const crypto=require('node:crypto');
const {createPrivilegedFactorRecoveryNotificationPolicy}=require('./privileged-factor-recovery-notification-policy');
const ROUTE_SCHEMA='P9_RECOVERY_ROUTE_BINDING_V1';
const ROUTE_SET_SCHEMA='P9_RECOVERY_ROUTE_SET_V1';
function deny(){const e=new Error('Privileged factor recovery route denied.');e.code='permission-denied';throw e;}
function exact(v,n){if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join('|')!==[...n].sort().join('|'))deny();return v;}
function opaque(v){if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))deny();return v;}
function kind(audience){return audience==='security'||audience==='subject-security'?'PAL_SECURITY_OPERATIONS':'PAL_ACCOUNT_SECURITY';}
function bindingId(row,route){return crypto.createHash('sha256').update(JSON.stringify([ROUTE_SCHEMA,row.notificationId,row.recipientUid,
  row.audience,route.routeKind,route.routeRef]),'utf8').digest('hex');}
function routeSetId(eventId,subjectRecipientUid,securityRecipientUids,bindings){return crypto.createHash('sha256').update(JSON.stringify(
  [ROUTE_SET_SCHEMA,eventId,subjectRecipientUid,securityRecipientUids,bindings.length,bindings.map(row=>[row.schemaVersion,row.routeBindingId,
    row.notificationId,row.eventId,row.recipientUid,row.audience,row.routeKind,row.routeRef])]),'utf8').digest('hex');}
function createPrivilegedFactorRecoveryRoutePolicy({recipientAuthority,readRouteProjection}={}){
  if(typeof recipientAuthority?.resolve!=='function'||typeof readRouteProjection!=='function')deny();return Object.freeze({resolve:async event=>{
    try{const authority=exact(await recipientAuthority.resolve(event),['subjectRecipientUid','securityRecipientUids']);
      if(authority.subjectRecipientUid!==event?.subjectUid)deny();const valid=createPrivilegedFactorRecoveryNotificationPolicy(
        {securityRecipientUids:authority.securityRecipientUids}).createPlan(event),result=[];for(const row of valid){const routeKind=kind(row.audience),route=
      exact(await readRouteProjection(row.recipientUid,routeKind),['recipientUid','routeKind','routeRef','status','verified','version']);
      if(route.recipientUid!==row.recipientUid||route.routeKind!==routeKind||route.status!=='active'||route.verified!==true||route.version!==1)deny();
      result.push(Object.freeze({schemaVersion:ROUTE_SCHEMA,routeBindingId:bindingId(row,route),notificationId:row.notificationId,
        eventId:row.eventId,recipientUid:row.recipientUid,audience:row.audience,routeKind,routeRef:opaque(route.routeRef)}));}
    const securityRecipientUids=Object.freeze([...authority.securityRecipientUids]),bindings=Object.freeze(result);
    return Object.freeze({schemaVersion:ROUTE_SET_SCHEMA,routeSetId:routeSetId(event.eventId,authority.subjectRecipientUid,
      securityRecipientUids,bindings),eventId:event.eventId,subjectRecipientUid:authority.subjectRecipientUid,securityRecipientUids,
      routeCount:bindings.length,bindings});}catch{deny();}}});}

module.exports={ROUTE_SCHEMA,ROUTE_SET_SCHEMA,createPrivilegedFactorRecoveryRoutePolicy};
