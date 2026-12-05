// Reusable actual current-service composition with synthetic transaction/Auth ports.
// No SDK, network, emulator, browser, persisted data or historical source loader.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {fixture as transactionFixture} from './linked-field-submission-fixture.mjs';
import {dailyRevisionRuntimeFixture,exerciseDailyRevisionJourney} from '../security-emulator/daily-revision-runtime-fixture.mjs';
import {buildLegacyIncidentCandidates} from '../../tools/package8-legacy-incident-candidate.mjs';
const require=createRequire(import.meta.url);
const {createDailySafetyCompletionCallableCandidate:create}=require('../../functions/daily-safety-completion-callable-candidate');
const snapshots=require('../../functions/linked-field-snapshot-providers');
const {prepareDailySafetyRevisionBase:prepareBase}=require('../../functions/daily-safety-revision-policy');
const catalog=require('../../functions/linked-field-form-catalog.json');
const classifier={exports:{}};new Function('module','exports',buildLegacyIncidentCandidates().policy)(classifier,classifier.exports);
export const dailyCompletionRouteNames=['getDailySafetyRevisionBaseV1','createDailySafetyRevisionV1','reconcileDailySafetyRevisionV1',
  'assignDailySafetyRevisionAttendeeV1','reconcileDailySafetyRevisionAttendeeAssignmentV1','signDailySafetyRevisionV2',
  'reconcileDailySafetyRevisionSignatureV2','finalizeDailySafetyRevisionV1','reconcileDailySafetyRevisionCompletionV1','getMyDailySafetySignoffV1'];
class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
class Timestamp{constructor(seconds,nanoseconds){this._seconds=seconds;this._nanoseconds=nanoseconds;}get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
class FieldValue{static serverTimestamp(){return new FieldValue();}}


const names=dailyCompletionRouteNames;
export function completionCurrentFixture(){
  const model=transactionFixture(),f=dailyRevisionRuntimeFixture('revision-'+'e'.repeat(32),{
    prepareBase,catalog,snapshotAuth:snapshots.snapshotLinkedFieldAuth,snapshotEmployee:snapshots.snapshotLinkedFieldEmployee});
  model.docs.clear();for(const [p,row]of f.seed)model.docs.set(p,structuredClone(row));
  let mode='enabled',writes=0,settled=null;const configurations=[];
  const convert=value=>{
    if(Array.isArray(value))return value.map(convert);
    if(!value||typeof value!=='object')return value;
    return Object.fromEntries(Object.entries(value).map(([k,v])=>[k,k==='createdAt'&&v&&Object.hasOwn(v,'seconds')?
      new Timestamp(v.seconds+900,v.nanoseconds):convert(v)]));
  };
  const db={...model.options.db,runTransaction:async(callback,options)=>{
    let staged=0;const result=await model.options.db.runTransaction(tx=>{
      staged=0;return callback({...tx,get:async ref=>{const row=await tx.get(ref);return ref.path?{...row,data:()=>convert(row.data())}:row;},
        create:(ref,data)=>{staged++;return tx.create(ref,data);}});
    },options);writes+=staged;if(settled)settled(staged);return result;
  }};
  const options={onCall:(config,callback)=>{configurations.push(config);return callback;},HttpsError,db,
    authApi:{getUser:async uid=>{assert.ok(f.auths.has(uid));return structuredClone(f.auths.get(uid));}},
    Timestamp,FieldValue,now:()=>1000,readActivationMode:()=>mode,
    serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com',
    canUseLegacyFieldForm:classifier.exports.canUseLegacyFieldForm};
  const routes=create(options),service=Object.fromEntries(['getBase','createRevision','reconcile','assignRevisionAttendee',
    'reconcileRevisionAttendeeAssignment','signRevision','reconcileRevisionSignature','finalizeRevision','reconcileRevisionCompletion','getMySignoff']
    .map((method,i)=>[method,routes[names[i]]]));
  const prepare=()=>exerciseDailyRevisionJourney({fixture:f,service,
    readRevision:async()=>structuredClone(model.docs.get(f.groups[0][0])),writeCount:()=>writes});
  const request=()=>({auth:f.auth(f.author),data:{projectId:f.project,revisionId:f.revisionId,
    expectedRevisionFingerprint:model.docs.get(f.groups[0][0]).signoffRequirement.revisionFingerprint,
    correlationId:'completion-correlation-001',idempotencyKey:'completion-operation-001'}});
  return {model,f,options,routes,service,configurations,prepare,request,writes:()=>writes,setMode:v=>mode=v,onSettled:fn=>settled=fn};
}
