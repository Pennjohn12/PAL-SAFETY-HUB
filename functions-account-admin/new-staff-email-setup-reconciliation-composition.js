'use strict';

// Local composition only. It reuses the single durable receipt authority and
// the existing read-only reconciliation adapter; it creates no alternate reader.
const {createNewStaffEmailSetupReconciliationAdapter}=require(
  './new-staff-email-setup-reconciliation-adapter');
const HEX=/^[a-f0-9]{64}$/;
const RECEIPT_RESULT_KEYS=['decision','operationId','targetUid','receiptHash','createReceipt'];
const CURRENT_KEYS=['uid','email','createdAt','disabled','emailVerified','enrolledFactors'];
function deny(){const error=Error('New staff reconciliation composition denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function receipt(value,operationId){exact(value,RECEIPT_RESULT_KEYS);
  if(value.decision!=='OBSERVE_ONLY'||value.operationId!==operationId
    ||typeof value.receiptHash!=='string'||!HEX.test(value.receiptHash))deny();
  exact(value.createReceipt,['source','operationId','uid','email','authCreatedAt']);
  if(value.createReceipt.source!=='acknowledged-createUser-result'
    ||value.createReceipt.operationId!==operationId
    ||value.createReceipt.uid!==value.targetUid)deny();return value.createReceipt;}
function current(value){exact(value,CURRENT_KEYS);
  if(!Array.isArray(value.enrolledFactors))deny();return value;}

function createNewStaffEmailSetupReconciliationComposition({db,receiptAuthority,
  authProvider,nowSeconds}={}){
  if(typeof receiptAuthority?.readExact!=='function'
    ||typeof authProvider?.getCurrent!=='function')
    throw new TypeError('Trusted reconciliation composition dependencies required.');
  return createNewStaffEmailSetupReconciliationAdapter({db,nowSeconds,
    readCreateReceipt:async operationId=>receipt(await receiptAuthority.readExact({operationId}),
      operationId),
    getOperatorAuth:async uid=>current(await authProvider.getCurrent(uid)),
    getTargetAuth:async uid=>current(await authProvider.getCurrent(uid))});
}

module.exports={createNewStaffEmailSetupReconciliationComposition};
