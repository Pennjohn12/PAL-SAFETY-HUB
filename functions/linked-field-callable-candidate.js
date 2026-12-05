'use strict';
const {createLinkedFieldSessionService}=require('./linked-field-session-service');
const {createLinkedFieldHistoryCatalog}=require('./linked-field-history-catalog');
const {createLinkedFieldSubmissionSession}=require('./linked-field-submission-session');
const {createLinkedFieldCallableTransport:createCandidate}=require('./linked-field-callable-transport');
const ROUTES=Object.freeze({getLinkedEmployeeFieldRecordV1:'getRecord',changeIncidentReviewerV1:'changeReviewer'});
function createLinkedFieldCallableCandidate(options){return createCandidate(options,ROUTES,createLinkedFieldSessionService);}
// Separate local factory: does NOT expand either configured export surface.
function createLinkedFieldHistoryCatalogCallableCandidate(options){
  return createCandidate(options,{listLinkedEmployeeFieldHistoryV1:'list'},createLinkedFieldHistoryCatalog);
}
// Replaces only the inert submit route in the UNDEPLOYED candidate composition.
// No default entry/config/export is changed; drafts retain their separate
// existing local/writer paths, never masquerading as a final submission.
function createLinkedFieldSubmissionCallableCandidate(options){
  return createCandidate(options,{submitLinkedEmployeeFieldFormV2:'submit'},
    value=>createLinkedFieldSubmissionSession({...value,intent:'submitted-form'}));
}
module.exports={createLinkedFieldCallableCandidate,createLinkedFieldHistoryCatalogCallableCandidate,createLinkedFieldSubmissionCallableCandidate};
