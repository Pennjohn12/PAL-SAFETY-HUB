import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createRequire} from 'node:module';
import {buildDailySafetyRevisionRules} from '../tools/package8-daily-safety-revision-rules.mjs';
import {buildLegacyIncidentCandidates,sha} from '../tools/package8-legacy-incident-candidate.mjs';
const require=createRequire(import.meta.url);
const {createDailySafetyRevisionProductionBinding:bind}=require('../functions/daily-safety-revision-production-binding.js');
class Timestamp{constructor(s,n){this._seconds=s;this._nanoseconds=n;}get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
class FieldValue{static serverTimestamp(){return new FieldValue();}}
function options(){return {db:{doc:()=>{},collection:()=>{},runTransaction:()=>{}},authApi:{getUser:()=>{}},now:()=>1000,
  readActivationMode:()=> 'disabled',Timestamp,FieldValue,canUseLegacyFieldForm:()=>false};}
const denied={code:'permission-denied',message:'Daily safety revision is unavailable.'};
test('inactive SDK-shaped binding creates no request and refuses disabled dispatch',async()=>{
  let calls=0;const o=options();o.db.runTransaction=()=>{calls++;throw Error('PRIVATE');};
  const service=bind(o);assert.equal(calls,0);await assert.rejects(service.getBase({}),denied);assert.equal(calls,0);
  assert.deepEqual(Object.keys(service).sort(),['assignRevisionAttendee','authorizeStoredSignerInTransaction','createRevision','getBase','reconcile','reconcileRevisionAttendeeAssignment','reconcileRevisionSignature','signRevision']);
  for(const method of ['signRevision','reconcileRevisionSignature'])await assert.rejects(service[method]({}),{code:'permission-denied',message:'Daily safety signature is unavailable.'});
  assert.equal(calls,0);
  for(const method of ['assignRevisionAttendee','reconcileRevisionAttendeeAssignment'])await assert.rejects(service[method]({}),{code:'permission-denied',message:'Daily safety attendee assignment is unavailable.'});
  assert.equal(calls,0);
});
test('trusted binding refuses timestamp overrides unknown options malformed SDK and getters',()=>{
  let calls=0;const getter=options();Object.defineProperty(getter,'Timestamp',{enumerable:true,get(){calls++;throw Error('PRIVATE');}});
  for(const o of [{...options(),serverTimestamp:()=>({})},{...options(),Timestamp:class{}},getter])assert.throws(()=>bind(o),denied);
  assert.equal(calls,0);
});
test('source-only revision namespace reservations preserve all unrelated candidate rule bytes',()=>{
  const base=buildLegacyIncidentCandidates(),candidate=buildDailySafetyRevisionRules();
  let restored=candidate.rules;
  for(const p of [...candidate.patches].reverse()){
    assert.equal(restored.split(p.after).length,2);restored=restored.replace(p.after,()=>p.before);
  }
  assert.equal(restored,base.rules);assert.equal(sha(candidate.rules),candidate.sha256);
  assert.equal(candidate.state,'INACTIVE_IN_MEMORY_SOURCE_ONLY');
  for(const ns of ['dailySafetyRevisionOperations','dailySafetyRevisionAudits','dailySafetyRevisionSignatures','dailySafetyRevisionSignoffOperations','dailySafetyRevisionSignoffAudits',
    'dailySafetyRevisionSignerBindings','dailySafetyRevisionAssignmentClaims','dailySafetyRevisionAssignmentOperations','dailySafetyRevisionAssignmentAudits'])
    assert.ok(candidate.rules.includes('match /'+ns+'/{document=**} { allow read, write: if false; }'));
});
test('reserved revision IDs deny source-path model even without markers; ordinary IDs stay ordinary',()=>{
  const source=buildDailySafetyRevisionRules().rules,expression=source.match(/formId\.matches\('([^']+)'\)/)[1],re=new RegExp(expression);
  assert.equal(re.test('r_'+'a'.repeat(64)),true);assert.equal(re.test('s_'+'b'.repeat(64)),true);
  for(const ordinary of ['legacy-sheet','ordinary-inspection','r_notes','r_'+'a'.repeat(63)])assert.equal(re.test(ordinary),false);
  assert.match(source,/!linkedFieldServerRecord\(formId, resource.data\)/);
  assert.match(source,/!linkedFieldServerRecord\(formId, request.resource.data\)/);
  // Regex/source assertions only, NOT a Firestore rule evaluator/compiler.
});
test('revision modules parse without endpoint config active-page or SDK wiring',()=>{
  for(const name of ['daily-safety-revision-policy.js','daily-safety-revision-service.js','daily-safety-revision-production-binding.js','daily-safety-revision-signoff-policy.js','daily-safety-revision-signer-authorization.js','daily-safety-revision-signoff-reader.js','daily-safety-revision-signature-service.js',
    'daily-safety-revision-linked-identity.js','daily-safety-revision-assignment-records.js','daily-safety-revision-assignment-service.js']){
    const source=fs.readFileSync(new URL('../functions/'+name,import.meta.url),'utf8');new vm.Script(source);
    assert.doesNotMatch(source,/require\(['"](?:firebase|@google)|\bonCall\s*\(|\b(?:fetch|setInterval)\s*\(/);
  }
  assert.doesNotMatch(fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8'),/require\(['"].*daily-safety-revision/);
  assert.doesNotMatch(fs.readFileSync(new URL('../firebase.json',import.meta.url),'utf8'),/daily-safety-revision/);
});
