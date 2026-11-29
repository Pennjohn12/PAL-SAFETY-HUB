// Built-in-only models. No SDK, emulator, Auth service or external requests.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {fixture} from './linked-field-submission-fixture.mjs';
import {buildLegacyIncidentCandidates} from '../../tools/package8-legacy-incident-candidate.mjs';
import {dailyRevisionRuntimeFixture,exerciseDailyRevisionJourney} from '../security-emulator/daily-revision-runtime-fixture.mjs';
const require=createRequire(import.meta.url);
const {createDailySafetyRevisionService}=require('../../functions/daily-safety-revision-service');
const {createDailySafetyRevisionAssignmentService}=require('../../functions/daily-safety-revision-assignment-service');
const {createDailySafetyRevisionSignatureService:createLegacySignature}=require('../../functions/daily-safety-revision-signature-service');
const {createDailySafetyRevisionSignatureService}=require('../../functions/daily-safety-revision-signature-v2-service');
const snapshots=require('../../functions/linked-field-snapshot-providers');
const {prepareDailySafetyRevisionBase:prepareBase}=require('../../functions/daily-safety-revision-policy');
const catalog=require('../../functions/linked-field-form-catalog.json');
const {createDailySafetyRevisionCompletionService:createCompletion}=require('../../functions/daily-safety-revision-completion-service');
const classifier={exports:{}};new Function('module','exports',buildLegacyIncidentCandidates().policy)(classifier,classifier.exports);
export async function completionFixture({legacySignatures=false,seedOnly=false}={}){
  // Exercise actual current source, without changing any historical pinned bundle.
  const model=fixture(),source={prepareBase,catalog,snapshotAuth:snapshots.snapshotLinkedFieldAuth,
    snapshotEmployee:snapshots.snapshotLinkedFieldEmployee},original=dailyRevisionRuntimeFixture('revision-'+'c'.repeat(32),source);
  // V2 path IDs differ deliberately. Derive the two signature groups from the
  // new schema, not observed stored rows; all original seed/assignment paths stay.
  const {createHash}=require('node:crypto'),hash=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
  const signatureGroup=(actor,body)=>{const version='daily-safety-revision-signature-v2',op=hash([version,'operation',actor,body.idempotencyKey]);return [
    'dailySafetyRevisionSignatures/'+hash([version,'slot',original.project,original.revisionId,body.slotId]),
    'dailySafetyRevisionSignoffOperations/'+op,'dailySafetyRevisionSignoffAudits/'+op];};
  const groups=legacySignatures?original.groups:[original.groups[0],signatureGroup(original.author,original.supervisor),original.groups[2],signatureGroup(original.attendee,original.own)];
  const f={...original,groups,manifest:[...original.seed.keys(),...groups.flat()]};
  model.docs.clear();for(const [p,row]of f.seed)model.docs.set(p,structuredClone(row));
  let mode='enabled',writes=0,readHook=null,authHook=null,settledHook=null,timestampHook=null;
  const db={...model.options.db,runTransaction:(callback,options)=>{let staged=0;return model.options.db.runTransaction(tx=>{
    staged=0;return callback({...tx,get:async ref=>{if(readHook)readHook(ref);return tx.get(ref);},create:(ref,row)=>{staged++;return tx.create(ref,row);}});
  },options).then(result=>{writes+=staged;if(settledHook)settledHook(staged);return result;});}};
  const options={...model.options,db,authApi:{getUser:async uid=>{assert.ok(f.auths.has(uid));if(authHook)authHook(uid);return structuredClone(f.auths.get(uid));}},
    now:()=>1000,readActivationMode:()=>mode,canUseLegacyFieldForm:classifier.exports.canUseLegacyFieldForm,
    // Existing Map fixture stores seconds100. Shift READ projections for every
    // service consistently to1000 so signedAt is later than validAfter900.
    readTimestamp:v=>({seconds:v.seconds+900,nanoseconds:v.nanoseconds}),
    serverTimestamp:()=>{if(timestampHook)timestampHook();return model.options.serverTimestamp();}};
  const service={...createDailySafetyRevisionService(options),...(legacySignatures?createLegacySignature(options):createDailySafetyRevisionSignatureService(options)),...createDailySafetyRevisionAssignmentService(options)};
  if(!seedOnly)await exerciseDailyRevisionJourney({fixture:f,service,readRevision:async()=>structuredClone(model.docs.get(f.groups[0][0])),writeCount:()=>writes});
  const request=()=>({auth:f.auth(f.author),data:{projectId:f.project,revisionId:f.revisionId,
    expectedRevisionFingerprint:model.docs.get(f.groups[0][0]).signoffRequirement.revisionFingerprint,
    correlationId:'completion-correlation-001',idempotencyKey:'completion-operation-001'}});
  const completions=()=>[...model.docs].filter(([p])=>/^dailySafetyRevisionCompletion(?:s|Operations|Audits)\//.test(p));
  return {...model,f,options,request,completions,make:()=>createCompletion(options),makeSignV2:()=>createDailySafetyRevisionSignatureService(options),writes:()=>writes,setMode:v=>mode=v,
    onRead:hook=>readHook=hook,onAuth:hook=>authHook=hook,onSettled:hook=>settledHook=hook,onTimestamp:hook=>timestampHook=hook};
}
