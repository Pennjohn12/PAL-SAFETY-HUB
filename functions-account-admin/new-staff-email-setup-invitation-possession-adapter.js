'use strict';

const setupPolicy=require('./new-staff-email-setup-activation-policy');
const possessionPolicy=require('./new-staff-email-setup-invitation-possession-policy');
const HEX=/^[a-f0-9]{64}$/;
const REQUEST_KEYS=['operationId','invitationSecret'];
function deny(){const error=Error('New staff invitation possession transaction denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function same(left,right){return JSON.stringify(left)===JSON.stringify(right);}

function createNewStaffEmailSetupInvitationPossessionAdapter({db,receiptAuthority,
  getTargetAuth,nowSeconds}={}){
  if(typeof db?.get!=='function'||typeof db?.runTransaction!=='function'
    ||typeof receiptAuthority?.readExact!=='function'||typeof getTargetAuth!=='function'
    ||typeof nowSeconds!=='function')throw new TypeError('Trusted invitation dependencies required.');
  async function consume(request){exact(request,REQUEST_KEYS);
    if(typeof request.operationId!=='string'||!HEX.test(request.operationId)
      ||typeof request.invitationSecret!=='string')deny();
    const operationId=request.operationId,invitationSecret=request.invitationSecret;
    try{const durable=await receiptAuthority.readExact({operationId});
      const createReceipt=setupPolicy.snapshotCreateReceipt(durable?.createReceipt);
      const initial=await db.get(`staffSetupProvenance/${operationId}`);
      const targetAuth=setupPolicy.snapshotTargetAuth(await getTargetAuth(createReceipt.uid));
      return await db.runTransaction(async tx=>{
        if(typeof tx?.get!=='function'||typeof tx?.create!=='function')deny();
        const origin=await tx.get(`staffSetupProvenance/${operationId}`);
        if(!same(origin,initial))deny();
        const originAudit=await tx.get(`staffSetupAudit/${operationId}_3`);
        const profile=await tx.get(`users/${createReceipt.uid}`);
        const claim=await tx.get(`staffSetupEmailSetupClaims/${operationId}`);
        if(!claim||typeof claim.setupId!=='string'||!HEX.test(claim.setupId))deny();
        const setup=await tx.get(`staffSetupEmailSetups/${claim.setupId}`);
        const reservationAudit=await tx.get(`staffSetupEmailSetupAudit/${claim.setupId}_1`);
        const activationAudit=await tx.get(`staffSetupEmailSetupAudit/${claim.setupId}_2`);
        const possessionId=possessionPolicy.possessionIdFor(claim.setupId);
        const existing=await tx.get(`staffSetupEmailSetupPossessions/${possessionId}`);
        const existingAudit=await tx.get(`staffSetupEmailSetupPossessionAudit/${possessionId}_1`);
        const result=possessionPolicy.consumeInvitationPossession({claim,setup,reservationAudit,
          activationAudit,origin,originAudit,profile,createReceipt,invitationSecret,currentAuth:targetAuth,
          now:nowSeconds(),existing,existingAudit});
        if(result.decision==='CONFIRM_INVITATION_POSSESSION'){
          tx.create(`staffSetupEmailSetupPossessions/${possessionId}`,result.nextRecord);
          tx.create(`staffSetupEmailSetupPossessionAudit/${possessionId}_1`,result.event);}
        const {nextRecord,event,...bounded}=result;return Object.freeze(bounded);
      });}catch{deny();}}
  return Object.freeze({consume});
}

module.exports={createNewStaffEmailSetupInvitationPossessionAdapter};
