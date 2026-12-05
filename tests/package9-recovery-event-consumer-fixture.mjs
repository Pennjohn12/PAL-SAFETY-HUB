import crypto from 'node:crypto';
import {createRequire} from 'node:module';

const require=createRequire(import.meta.url);
const {createPrivilegedFactorRecoveryRecipientAuthority}=
  require('../functions/privileged-factor-recovery-recipient-authority');
const {createPrivilegedFactorRecoveryRoutePolicy}=
  require('../functions/privileged-factor-recovery-route-policy');
const {createPrivilegedFactorRecoveryDeliveryEnvelopeComposer}=
  require('../functions/privileged-factor-recovery-delivery-envelope');

export function consumerComposer({subjectState='factor-recovery-pending',routeSalt='original'}={}){
  const state={subjectState,routeSalt};
  const recipientAuthority=createPrivilegedFactorRecoveryRecipientAuthority({
    securityRecipientUids:['admin-1','admin-2'],
    readProfileProjection:async uid=>({uid,role:'admin',accessLevel:'admin',
      accountState:uid==='admin-target'?state.subjectState:'active',
      disabled:uid==='admin-target'?state.subjectState!=='active':false}),
    readAuthUserProjection:async uid=>({uid,disabled:false,emailVerified:true})
  });
  const routePolicy=createPrivilegedFactorRecoveryRoutePolicy({recipientAuthority,
    readRouteProjection:async(recipientUid,routeKind)=>({recipientUid,routeKind,
      routeRef:crypto.createHash('sha256').update(`${state.routeSalt}:${recipientUid}:${routeKind}`).digest('hex'),
      status:'active',verified:true,version:1})});
  return {state,composer:createPrivilegedFactorRecoveryDeliveryEnvelopeComposer({routePolicy})};
}
