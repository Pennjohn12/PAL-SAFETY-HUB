'use strict';

const crypto=require('crypto');
const HEX=/^[a-f0-9]{64}$/;
const INPUT_KEYS=['operationId','issuer'];
function deny(){const error=Error('New staff invitation issue denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function defaultSecret(){return crypto.randomBytes(32).toString('base64url');}

function createNewStaffEmailSetupInvitationIssueCoordinator({receiptAuthority,reservation,
  mailer,generateSecret=defaultSecret}={}){
  if(typeof receiptAuthority?.readExact!=='function'||typeof reservation?.reserve!=='function'
    ||typeof mailer?.deliver!=='function'||typeof generateSecret!=='function')
    throw new TypeError('Trusted invitation issue dependencies required.');
  async function issue(input){exact(input,INPUT_KEYS);
    if(typeof input.operationId!=='string'||!HEX.test(input.operationId))deny();
    try{const durable=await receiptAuthority.readExact({operationId:input.operationId});
      const createReceipt=durable?.createReceipt;if(!createReceipt)deny();
      const invitationSecret=generateSecret();
      if(typeof invitationSecret!=='string'||invitationSecret.length<43
        ||!/^[A-Za-z0-9_-]+$/.test(invitationSecret))deny();
      const reserved=await reservation.reserve({operationId:input.operationId,
        issuer:input.issuer,createReceipt,invitationSecret});
      exact(reserved,['decision','operationId','setupId']);
      if(reserved.operationId!==input.operationId||!HEX.test(reserved.setupId))deny();
      if(reserved.decision==='OBSERVE_ONLY')return Object.freeze({decision:'OBSERVE_ONLY',
        operationId:input.operationId,setupId:reserved.setupId,deliveryAcknowledged:false,
        enableAuthorized:false,profileActivationAuthorized:false,roleAuthorized:false});
      if(reserved.decision!=='RESERVE_EMAIL_SETUP')deny();
      const acknowledged=await mailer.deliver(Object.freeze({operationId:input.operationId,
        setupId:reserved.setupId,targetEmail:createReceipt.email,invitationSecret}));
      exact(acknowledged,['deliveryId','acceptedAt']);
      if(typeof acknowledged.deliveryId!=='string'||acknowledged.deliveryId.length<1
        ||!Number.isSafeInteger(acknowledged.acceptedAt))deny();
      return Object.freeze({decision:'INVITATION_DELIVERY_ACKNOWLEDGED',
        operationId:input.operationId,setupId:reserved.setupId,deliveryAcknowledged:true,
        enableAuthorized:false,profileActivationAuthorized:false,roleAuthorized:false});
    }catch{deny();}}
  return Object.freeze({issue});
}

module.exports={createNewStaffEmailSetupInvitationIssueCoordinator};
