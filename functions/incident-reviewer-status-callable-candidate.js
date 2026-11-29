'use strict';
const {createLinkedFieldCallableTransport}=require('./linked-field-callable-transport');
const {createIncidentReviewerStatusSession}=require('./incident-reviewer-status-session');
// Separate local prototype: not in the configured entries or ten-route bundle.
// Real onCall token verification and native SDK registration remain untested.
function createIncidentReviewerStatusCallableCandidate(options){
  return createLinkedFieldCallableTransport(options,{getIncidentReviewerAssignmentStatusV1:'getStatus'},createIncidentReviewerStatusSession);
}
module.exports={createIncidentReviewerStatusCallableCandidate};
