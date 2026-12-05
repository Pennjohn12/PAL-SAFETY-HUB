'use strict';
const {createIncidentReviewerAccess,createIncidentReviewerDecisionReader}=require('./incident-reviewer-access');
const {createLinkedFieldHistoryTransaction}=require('./linked-field-history-transaction');
const {createLinkedFieldTimestampProviders}=require('./linked-field-submission-production-binding');
// Unwired composition. Supplies the same fixed SDK timestamp readers to the
// designation store and single-record history reader. No caller-injected grant,
// MFA decision, role policy or timestamp parser. No SDK initialization/export.
function createIncidentReviewerProductionBinding(options){
  try{
    const keys=['db','authApi','Timestamp','FieldValue','now'];
    if(!options||typeof options!=='object'||Array.isArray(options)||![Object.prototype,null].includes(Object.getPrototypeOf(options))
      ||Reflect.ownKeys(options).length!==keys.length)throw Error();
    const value=Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(options,key);
      if(!d?.enumerable||!Object.hasOwn(d,'value'))throw Error();return [key,d.value];}));
    const times=createLinkedFieldTimestampProviders(value);
    const access=createIncidentReviewerAccess({db:value.db,authApi:value.authApi,now:value.now,...times});
    const readIncidentReviewerDecision=createIncidentReviewerDecisionReader({db:value.db,readTimestamp:times.readTimestamp});
    const history=createLinkedFieldHistoryTransaction({db:value.db,authApi:value.authApi,readTimestamp:times.readTimestamp,readIncidentReviewerDecision});
    return Object.freeze({execute:access.execute,get:history.get});
  }catch{throw Error('INCIDENT_REVIEWER_BINDING_DENIED');}
}
module.exports={createIncidentReviewerProductionBinding};
