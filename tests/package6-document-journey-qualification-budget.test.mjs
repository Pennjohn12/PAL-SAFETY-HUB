import test from 'node:test';
import assert from 'node:assert/strict';
import {createDocumentJourneyQualificationBudget,QUALIFICATION_OPERATIONS,QUALIFICATION_EFFECT_KEYS,QUALIFICATION_EMPTY_COLLECTIONS,QUALIFICATION_ACTOR_ROLES} from '../tools/package6-document-journey-qualification-budget.mjs';
import {LOCK_RUNTIME_BUNDLE} from '../tools/package6-document-lock-runtime-source.mjs';
import {buildDocumentDownloadLockSource} from '../tools/package6-document-download-lock-source.mjs';
import {loadDocumentHost} from './helpers/package6-document-server-fixture.mjs';
import {createDocumentReviewFixture} from './helpers/package6-document-review-fixture.mjs';
const input=()=>({owner:'p6document-'+'a'.repeat(32),bundleSha256:LOCK_RUNTIME_BUNDLE,officeUid:'synthetic-office',adminUid:'synthetic-admin',employeeUid:'synthetic-employee',backendId:'memory:qualification-test'});
const evidence=p=>({mode:'synthetic-memory',backendId:p.backendId,routeBackendId:p.backendId,exclusive:true,emptyCollections:[...QUALIFICATION_EMPTY_COLLECTIONS],absentProfiles:[p.officeUid,p.adminUid,p.employeeUid].map(uid=>'users/'+uid),authUsersAbsent:[p.officeUid,p.adminUid,p.employeeUid]});
const receipt=(setup,index=0)=>{const uid=[input().officeUid,input().adminUid,input().employeeUid][index];return {...Object.fromEntries(QUALIFICATION_EFFECT_KEYS.map(key=>[key,setup&&['profileWrites','authCreates'].includes(key)?1:0])),outcome:setup?'created':'permission-denied',profilePaths:setup?['users/'+uid]:[],authUids:setup?[uid]:[],roles:setup?[QUALIFICATION_ACTOR_ROLES[index]]:[]};};
const ready=()=>{const p=input(),b=createDocumentJourneyQualificationBudget(p);b.assertIsolation(evidence(p));return b;};
const actors=b=>{for(const [index,name]of QUALIFICATION_OPERATIONS.slice(0,3).entries())b.settle(b.begin(name),receipt(true,index));};
const denied=fn=>assert.throws(fn,{message:'P6_DOCUMENT_QUALIFICATION_BUDGET_DENIED'});
test('six finite synthetic operations preserve separate canonical allowance',()=>{
  const b=ready(),profiles=new Map(),auth=new Map();
  for(const [index,name]of QUALIFICATION_OPERATIONS.entries()){
    const ticket=b.begin(name),r=receipt(index<3,index);
    if(index<3){const uid=[input().officeUid,input().adminUid,input().employeeUid][index];assert.equal(profiles.has(uid),false);assert.equal(auth.has(uid),false);profiles.set(uid,{synthetic:true});auth.set(uid,{synthetic:true});}
    b.settle(ticket,r);
  }
  const d=b.requireComplete();assert.equal(d.completed,6);assert.equal(profiles.size,3);assert.equal(auth.size,3);
  assert.deepEqual(d.totals,{profileWrites:3,authCreates:3,applicationWrites:0,auditEvents:0,approvalCreates:0,objectWrites:0,signs:0});
  assert.equal(d.canonicalApplicationWrites,31);for(const k of ['canonicalBudgetExpanded','nativeQualified','executionReady','ownershipCredit','cleanupReady'])assert.equal(d[k],false);
  assert.ok(Object.isFrozen(d.totals));denied(()=>b.begin(QUALIFICATION_OPERATIONS[0]));
});
test('isolation rejects shared/native, mismatched routes and occupied scope',()=>{
  for(const patch of [{mode:'native'},{backendId:'memory:other-test'},{routeBackendId:'memory:other-test'},{exclusive:false},{emptyCollections:[]},{absentProfiles:[]},{authUsersAbsent:[]}]){
    const p=input(),b=createDocumentJourneyQualificationBudget(p);denied(()=>b.assertIsolation({...evidence(p),...patch}));assert.equal(b.diagnostic().unsafe,true);denied(()=>b.assertIsolation(evidence(p)));
  }
  denied(()=>createDocumentJourneyQualificationBudget({...input(),backendId:'https://live.example'}));
  denied(()=>createDocumentJourneyQualificationBudget({...input(),adminUid:input().officeUid}));
  denied(()=>createDocumentJourneyQualificationBudget({...input(),bundleSha256:'0'.repeat(64)}));
});
test('descriptor and proxy attacks rejected without invoking payload getters/traps',()=>{
  let called=0;const p=input();Object.defineProperty(p,'officeUid',{enumerable:true,get(){called++;return 'synthetic-office';}});denied(()=>createDocumentJourneyQualificationBudget(p));
  denied(()=>createDocumentJourneyQualificationBudget(new Proxy(input(),{ownKeys(){called++;return [];}})));
  const isolate=createDocumentJourneyQualificationBudget(input()),e=evidence(input());e.emptyCollections[0]=new Proxy({}, {getPrototypeOf(){called++;return Object.prototype;}});denied(()=>isolate.assertIsolation(e));
  const b=ready(),t=b.begin(QUALIFICATION_OPERATIONS[0]),r=receipt(true);Object.defineProperty(r,'authCreates',{enumerable:true,get(){called++;return 1;}});denied(()=>b.settle(t,r));assert.equal(called,0);
});
test('overlap, replay, out-of-order, forged tickets, partial setup and unfinished runs poison permanently',()=>{
  for(const attack of [
    b=>b.begin('SETUP_ADMIN'),b=>{b.begin('SETUP_OFFICE');b.begin('SETUP_OFFICE');},
    b=>{const t=b.begin('SETUP_OFFICE');b.settle({...t},receipt(true));},
    b=>{const t=b.begin('SETUP_OFFICE');b.settle(t,{...receipt(true),authCreates:0});},
    b=>{const t=b.begin('SETUP_OFFICE');b.settle(t,receipt(true));b.settle(t,receipt(true));},
    b=>b.requireComplete(),b=>{const t=b.begin('SETUP_OFFICE');b.fail(t);}
  ]){const b=ready();denied(()=>attack(b));assert.equal(b.diagnostic().unsafe,true);denied(()=>b.begin('SETUP_OFFICE'));}
});
test('all denial side effects and successful responses fail closed',()=>{
  for(const key of [...QUALIFICATION_EFFECT_KEYS,'outcome']){const b=ready();actors(b);const t=b.begin(QUALIFICATION_OPERATIONS[3]);denied(()=>b.settle(t,{...receipt(false),[key]:key==='outcome'?'allowed':1}));assert.equal(b.diagnostic().completed,3);assert.equal(b.diagnostic().unsafe,true);}
});
test('setup identities and roles are exact, no extra identities allowed on denial',()=>{
  for(const [key,value]of [['profilePaths',['users/unowned-actor']],['authUids',['unowned-actor']],['roles',['Admin']],['roles',['office']],['profilePaths',[]],['authUids',['synthetic-office','extra-actor']]]){
    const b=ready(),t=b.begin('SETUP_OFFICE');denied(()=>b.settle(t,{...receipt(true),[key]:value}));assert.equal(b.diagnostic().unsafe,true);
  }
  for(const key of ['profilePaths','authUids','roles']){
    const b=ready();actors(b);const t=b.begin(QUALIFICATION_OPERATIONS[3]);denied(()=>b.settle(t,{...receipt(false),[key]:['unexpected']}));
  }
});
test('current lock host actually denies three pre-authority probes without modeled effects',async()=>{
  const f=createDocumentReviewFixture(),routes=loadDocumentHost(buildDocumentDownloadLockSource())(f.options),b=ready();actors(b);
  // Existing fixture has synthetic actors already; this validates handler effects,
  // NOT actor creation, absent native profiles, or native backend isolation.
  const before={rows:structuredClone([...f.rows]),objects:f.objectEntries(),mutations:f.mutations.length,counts:f.counts(),review:f.reviewCounts()};
  const requests=[['getSensitiveIntakeVaultV1',{data:{intakeId:f.intakeId,purpose:'Synthetic bounded denial'}}],
    ['getSensitiveIntakeVaultV1',{auth:f.employeeAuth(),data:{intakeId:f.intakeId,purpose:'Synthetic bounded denial'}}],
    ['listSensitiveVaultApprovalsV1',{auth:f.reviewerAuth(),data:{purpose:'Synthetic bounded denial'}}]];
  for(const [i,[route,request]]of requests.entries()){
    const t=b.begin(QUALIFICATION_OPERATIONS[i+3]);await assert.rejects(routes[route](request),{code:'permission-denied'});
    assert.deepEqual(structuredClone([...f.rows]),before.rows);assert.deepEqual(f.objectEntries(),before.objects);
    assert.equal(f.mutations.length,before.mutations);assert.deepEqual(f.counts(),before.counts);assert.deepEqual(f.reviewCounts(),before.review);
    b.settle(t,receipt(false));
  }
  assert.equal(b.requireComplete().completed,6);
});
