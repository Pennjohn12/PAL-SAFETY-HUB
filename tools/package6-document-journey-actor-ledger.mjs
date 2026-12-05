// Inert, separate three-profile create ledger. Native read/commit/IO provenance
// must be supplied by the qualified owner; this module never imports an SDK,
// dispatches a write, creates an Auth user, or deletes a document.
import {types,isDeepStrictEqual} from 'node:util';
import {LOCK_RUNTIME_BUNDLE} from './package6-document-lock-runtime-source.mjs';
import {captureDocumentCommitRequest,captureDocumentCommitResponse} from './package6-document-flow-runtime-witness-source.mjs';
const DATABASE='projects/pal-safety-hub-staging/databases/(default)';
const deny=()=>Error('P6_JOURNEY_ACTOR_LEDGER_DENIED');
function record(v,keys){
 if(!v||types.isProxy(v)||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)throw deny();
 return Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(v,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))throw deny();return[k,d.value];}));
}
function array(v,n){if(types.isProxy(v)||!Array.isArray(v)||Object.getPrototypeOf(v)!==Array.prototype||Object.getOwnPropertyDescriptor(v,'length').value!==n||Reflect.ownKeys(v).length!==n+1)throw deny();return Array.from({length:n},(_,i)=>{const d=Object.getOwnPropertyDescriptor(v,String(i));if(!d?.enumerable||!Object.hasOwn(d,'value'))throw deny();return d.value;});}
function methods(v,names){return Object.fromEntries(names.map(k=>{if(!v||types.isProxy(v))throw deny();const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value')||typeof d.value!=='function'||types.isProxy(d.value))throw deny();return[k,(...a)=>Reflect.apply(d.value,v,a)];}));}
function stamp(value){if(!value||types.isProxy(value))throw deny();const hasNanos=Object.hasOwn(value,'nanos'),v=record(value,hasNanos?['seconds','nanos']:['seconds']),nanos=hasNanos?v.nanos:0;if(typeof v.seconds!=='string'||! /^(0|[1-9][0-9]*)$/.test(v.seconds)||v.seconds.length>12||!Number.isSafeInteger(nanos)||nanos<0||nanos>999999999)throw deny();const s=BigInt(v.seconds);if(s>253402300799n)throw deny();return s*1000000000n+BigInt(nanos);}
const flags=Object.freeze({executionReady:false,nativeQualified:false,durabilityQualified:false,ownershipCredit:false,cleanupReady:false,authUsersCreated:0});
export function createDocumentJourneyActorLedger({owner,officeUid,adminUid,employeeUid,startedAtMs,notAfterMs,readRows,writer,assertScope}){
 if(typeof owner!=='string'||!/^p6document-[a-f0-9]{32}$/.test(owner)||!Number.isSafeInteger(startedAtMs)||startedAtMs<0||!Number.isSafeInteger(notAfterMs)||notAfterMs<startedAtMs||notAfterMs-startedAtMs>300000||typeof readRows!=='function'||types.isProxy(readRows)||typeof assertScope!=='function'||types.isProxy(assertScope))throw deny();
 const roles=['office','admin','employee'],uids=[officeUid,adminUid,employeeUid];
 if(new Set(uids).size!==3||uids.some(uid=>typeof uid!=='string'||!/^synthetic-[A-Za-z0-9_-]{1,100}$/.test(uid)))throw deny();
 const rows=Object.freeze(uids.map((uid,i)=>Object.freeze({path:'users/'+uid,data:Object.freeze({uid,email:uid+'@example.invalid',role:roles[i],accessLevel:roles[i],accountState:'active',disabled:false,sensitiveVaultAccess:i!==2})})));
 const paths=Object.freeze(rows.map(r=>r.path)),w=methods(writer,['create','append','close']);
 let phase='NEW',unsafe=false,busy=false,closed=false,primary=null,pending=null,versions=null,lines=0;
 const fail=code=>{unsafe=true;primary??=code;throw deny();};
 function current(){if(unsafe||closed)fail('TERMINAL');if(assertScope()!==true||unsafe||closed)fail('SCOPE');}
 function available(){current();if(busy)fail('REENTRY');}
 function persist(row,create=false){const text=JSON.stringify(row)+'\n';if(Buffer.byteLength(text)>4096||lines>=3)fail('JOURNAL_CAP');if(w[create?'create':'append'](text)!==true||unsafe||closed)fail('JOURNAL_WRITE');lines++;}
 function request(raw){
  const projected=captureDocumentCommitRequest(raw),v=record(raw,['database','writes']);
  if(v.database!==DATABASE||projected.transaction||!isDeepStrictEqual(projected.paths,paths))fail('REQUEST_SCOPE');
  const writes=array(v.writes,3);
  writes.forEach((input,i)=>{const a=record(input,['update','currentDocument']),u=record(a.update,['name','fields']);
   if(record(a.currentDocument,['exists']).exists!==false||u.name!==DATABASE+'/documents/'+paths[i])fail('CREATE_ONLY');
   const fields=record(u.fields,Object.keys(rows[i].data));
   for(const [k,value]of Object.entries(rows[i].data)){const kind=typeof value==='boolean'?'booleanValue':'stringValue';if(record(fields[k],[kind])[kind]!==value)fail('PROFILE_CONTENT');}
  });return projected.sha256;
 }
 async function observed(expectedAbsent){
  const snapshots=array(await readRows(paths),3);current();
  snapshots.forEach((value,i)=>{const s=record(value,expectedAbsent?['path','exists']:['path','exists','data','updateTime']);
   if(s.path!==paths[i]||s.exists!==!expectedAbsent)fail('READ_SCOPE');
   if(!expectedAbsent){const data=record(s.data,Object.keys(rows[i].data));for(const [k,v]of Object.entries(data))if(typeof v!==typeof rows[i].data[k]||v!==rows[i].data[k])fail('READ_CONTENT');if(stamp(s.updateTime)!==versions[i])fail('READ_VERSION');}
  });
 }
 async function verifyAbsent(){
  let owns=false;try{if(busy)fail('REENTRY');busy=true;owns=true;current();if(phase!=='NEW')fail('ORDER');phase='READING_ABSENCE';await observed(true);current();
   persist({version:1,kind:'ACTOR_SETUP_PLAN',owner,bundleSha256:LOCK_RUNTIME_BUNDLE,paths,creates:3,authCreates:0,startedAtMs,notAfterMs},true);current();phase='ABSENT';
  }catch{unsafe=true;primary??='ABSENCE';throw deny();}finally{if(owns)busy=false;}
 }
 function beforeCommit(raw){
  let owns=false;try{if(busy)fail('REENTRY');busy=true;owns=true;current();if(phase!=='ABSENT')fail('ORDER');const sha=request(raw),token=Object.freeze({});
   pending={token,raw,sha};phase='PENDING';persist({version:1,kind:'ACTOR_SETUP_REQUEST',paths,requestSha256:sha});current();if(request(raw)!==sha)fail('REQUEST_CHANGED');return token;
  }catch{unsafe=true;primary??='BEFORE';throw deny();}finally{if(owns)busy=false;}
 }
 function afterCommit(token,response){
  let owns=false;try{if(busy)fail('REENTRY');busy=true;owns=true;current();if(phase!=='PENDING'||!pending||token!==pending.token)fail('ASSOCIATION');
   if(request(pending.raw)!==pending.sha)fail('REQUEST_CHANGED');
   const digest=captureDocumentCommitResponse(response),r=record(response,['commitTime','writeResults']),commit=stamp(r.commitTime),low=BigInt(startedAtMs)*1000000n,high=BigInt(notAfterMs)*1000000n;
   if(commit<low||commit>high)fail('COMMIT_TIME');
   const observedVersions=array(r.writeResults,3).map(value=>{if(!value||types.isProxy(value))fail('RESPONSE');const v=record(value,Object.hasOwn(value,'transformResults')?['updateTime','transformResults']:['updateTime']);if(Object.hasOwn(v,'transformResults'))array(v.transformResults,0);const t=stamp(v.updateTime);if(t<low||t>commit)fail('UPDATE_TIME');return t;});
   persist({version:1,kind:'ACTOR_SETUP_RESPONSE',requestSha256:pending.sha,responseSha256:digest,versions:observedVersions.map(String)});current();
   if(captureDocumentCommitResponse(response)!==digest||request(pending.raw)!==pending.sha)fail('RECEIPT_CHANGED');versions=observedVersions;pending=null;phase='OBSERVED';
  }catch{unsafe=true;primary??='AFTER';throw deny();}finally{if(owns)busy=false;}
 }
 async function validate(){let owns=false;try{if(busy)fail('REENTRY');busy=true;owns=true;current();if(phase!=='OBSERVED')fail('ORDER');phase='VALIDATING';await observed(false);current();phase='VALIDATED';return Object.freeze({profileCreates:3,paths,...flags});}catch{unsafe=true;primary??='VALIDATION';throw deny();}finally{if(owns)busy=false;}}
 function close(){if(closed)return;if(busy)fail('CLOSE_PENDING');closed=true;if(pending){unsafe=true;primary??='UNCONFIRMED_COMMIT';}try{w.close();}catch{unsafe=true;primary??='CLOSE';}phase='CLOSED';if(unsafe)throw deny();}
 return Object.freeze({rows,paths,verifyAbsent,beforeCommit,afterCommit,validate,close,
  diagnostic:()=>Object.freeze({phase,unsafe,busy,closed,primary,pending:!!pending,lines,profileCreates:versions?3:0,canonicalApplicationWrites:0,...flags})});
}
