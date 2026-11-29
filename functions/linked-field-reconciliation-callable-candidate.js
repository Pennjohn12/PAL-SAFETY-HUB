'use strict';
const {createLinkedFieldSubmissionSession}=require('./linked-field-submission-session');
const {createLinkedFieldCallableTransport}=require('./linked-field-callable-transport');

// INACTIVE LOCAL candidate. Not composed into either configured entry or any
// existing source profile. Verified Firebase transport is still required.
// This confirms only an exact earlier FINAL submission or needs-review incident;
// drafts cannot be promoted by asking this route to reconcile them. No client
// intent, actor, receipt, retry flag or legacy-document hint is accepted.
function createLinkedFieldReconciliationCallableCandidate(options){
  return createLinkedFieldCallableTransport(options,{reconcileLinkedEmployeeFieldSubmissionV1:'reconcile'},
    value=>createLinkedFieldSubmissionSession({...value,intent:'submitted-form'}));
}
module.exports={createLinkedFieldReconciliationCallableCandidate};
