// Inert synthetic-only actor/denial companion to the unchanged canonical budget.
// Receipts are modeled effects, never native isolation, execution or cleanup proof.
import {types, isDeepStrictEqual} from 'node:util';
import {LOCK_RUNTIME_BUNDLE} from './package6-document-lock-runtime-source.mjs';
const denied=()=>{throw Error('P6_DOCUMENT_QUALIFICATION_BUDGET_DENIED');};
function record(value,keys){
  if(!value||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)denied();
  return Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))denied();return [key,d.value];}));
}
function array(value){
  if(!Array.isArray(value)||types.isProxy(value)||Object.getPrototypeOf(value)!==Array.prototype)denied();
  const length=Object.getOwnPropertyDescriptor(value,'length').value;
  if(length>8||Reflect.ownKeys(value).length!==length+1)denied();
  return Array.from({length},(_,i)=>{const d=Object.getOwnPropertyDescriptor(value,String(i));if(!d?.enumerable||!Object.hasOwn(d,'value')||typeof d.value!=='string')denied();return d.value;});
}
export const QUALIFICATION_EFFECT_KEYS=Object.freeze(['profileWrites','authCreates','applicationWrites','auditEvents','approvalCreates','objectWrites','signs']);
// Qualification labels; adapters must derive them from the observed profile,
// not blindly assign the requested label to an arbitrary stored role.
export const QUALIFICATION_ACTOR_ROLES=Object.freeze(['Office','Admin','Employee']);
export const QUALIFICATION_EMPTY_COLLECTIONS=Object.freeze(['sensitiveVaultAuditEvents','sensitiveVaultAuditState','sensitiveDownloadApprovals','sensitiveFalsePositiveReviews']);
export const QUALIFICATION_OPERATIONS=Object.freeze(['SETUP_OFFICE','SETUP_ADMIN','SETUP_EMPLOYEE','DENY_UNAUTHENTICATED_VAULT','DENY_EMPLOYEE_VAULT','DENY_OFFICE_QUEUE']);
export function createDocumentJourneyQualificationBudget(input){
  const p=record(input,['owner','bundleSha256','officeUid','adminUid','employeeUid','backendId']);
  if(p.bundleSha256!==LOCK_RUNTIME_BUNDLE||typeof p.owner!=='string'||!/^p6document-[a-f0-9]{32}$/.test(p.owner)
    ||typeof p.backendId!=='string'||!/^memory:[A-Za-z0-9_-]{8,100}$/.test(p.backendId))denied();
  const uids=[p.officeUid,p.adminUid,p.employeeUid];
  if(new Set(uids).size!==3||uids.some(id=>typeof id!=='string'||!/^[A-Za-z0-9_-]{8,180}$/.test(id)))denied();
  const profiles=uids.map(uid=>'users/'+uid);
  let isolated=false,unsafe=false,pending=null,index=0;
  const totals=Object.fromEntries(QUALIFICATION_EFFECT_KEYS.map(key=>[key,0]));
  const poison=()=>{unsafe=true;denied();};
  const healthy=()=>{if(unsafe)denied();};
  function guarded(fn){try{return fn();}catch{unsafe=true;denied();}}
  function assertIsolation(evidence){return guarded(()=>{
    healthy();if(isolated||pending||index)poison();
    const v=record(evidence,['mode','backendId','routeBackendId','exclusive','emptyCollections','absentProfiles','authUsersAbsent']);
    if(v.mode!=='synthetic-memory'||v.backendId!==p.backendId||v.routeBackendId!==p.backendId||v.exclusive!==true
      ||!isDeepStrictEqual(array(v.emptyCollections),QUALIFICATION_EMPTY_COLLECTIONS)
      ||!isDeepStrictEqual(array(v.absentProfiles),profiles)||!isDeepStrictEqual(array(v.authUsersAbsent),uids))poison();
    isolated=true;return true;
  });}
  function begin(name){return guarded(()=>{
    healthy();if(!isolated||pending||index>=QUALIFICATION_OPERATIONS.length||name!==QUALIFICATION_OPERATIONS[index])poison();
    pending=Object.freeze({name,index});return pending;
  });}
  function settle(ticket,receipt){return guarded(()=>{
    healthy();if(!pending||ticket!==pending)poison();
    const v=record(receipt,[...QUALIFICATION_EFFECT_KEYS,'outcome','profilePaths','authUids','roles']);
    const setup=index<3;
    if(v.outcome!==(setup?'created':'permission-denied'))poison();
    for(const key of QUALIFICATION_EFFECT_KEYS){const expected=setup&&['profileWrites','authCreates'].includes(key)?1:0;if(v[key]!==expected)poison();}
    for(const [key,expected]of [['profilePaths',setup?[profiles[index]]:[]],['authUids',setup?[uids[index]]:[]],['roles',setup?[QUALIFICATION_ACTOR_ROLES[index]]:[]]])
      if(!isDeepStrictEqual(array(v[key]),expected))poison();
    for(const key of QUALIFICATION_EFFECT_KEYS)totals[key]+=v[key];
    pending=null;index++;return true;
  });}
  function fail(ticket){return guarded(()=>{healthy();if(!pending||ticket!==pending)poison();poison();});}
  function requireComplete(){return guarded(()=>{healthy();if(!isolated||pending||index!==QUALIFICATION_OPERATIONS.length)poison();return diagnostic();});}
  function diagnostic(){return Object.freeze({isolatedModel:isolated,unsafe,pending:pending?.name??null,completed:index,totalOperations:6,
    totals:Object.freeze({...totals}),canonicalApplicationWrites:31,canonicalBudgetExpanded:false,
    nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false});}
  return Object.freeze({assertIsolation,begin,settle,fail,requireComplete,diagnostic});
}
