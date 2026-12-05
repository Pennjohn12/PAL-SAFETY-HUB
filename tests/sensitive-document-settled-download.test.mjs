import test from 'node:test';
import assert from 'node:assert/strict';
import {createSensitiveDocumentJourney} from '../assets/js/security/sensitive-document-journey.js';
for(const status of ['open-requested','open-unconfirmed'])test(`settled ${status} retires file until explicit status refresh`,async()=>{
 let calls=0;const path='quarantine/newHireIntakes/intake-1/payrollIdUploads/file.pdf';
 const journey=createSensitiveDocumentJourney({captureUploadContext:()=>({current:()=>true}),captureReviewContext:()=>({current:()=>true}),upload:async()=>{},loadStatus:async()=>({status:'loaded',files:[{path,malwareScanStatus:'clean'}]}),loadApprovals:async()=>({status:'loaded',approvals:[]}),approve:async()=>{},requestDownload:async()=>{calls++;return {status};},requestReview:async()=>{},publish:()=>{}});
 await journey.loadStatus();await journey.requestDownload(encodeURIComponent(path));await journey.requestDownload(encodeURIComponent(path));
 assert.equal(calls,1,'settled open must not resend from the stale rendered file action');
 await journey.loadStatus();await journey.requestDownload(encodeURIComponent(path));assert.equal(calls,2,'a fresh status and explicit action may proceed');
});
