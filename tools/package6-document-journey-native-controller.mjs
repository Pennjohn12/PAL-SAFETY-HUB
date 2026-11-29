// Inert canonical native-client controller. Native SDK, backend exclusivity,
// actor setup and IO provenance remain the outer owner's responsibility.
// No SDK import, process launch, network or filesystem operation on import.
import {types,isDeepStrictEqual} from 'node:util';
import {LOCK_RUNTIME_BUNDLE} from './package6-document-lock-runtime-source.mjs';
import {createDocumentJourneyBackendGuard} from './package6-document-journey-backend-guard.mjs';
import {captureDocumentCommitRequest,captureDocumentCommitResponse} from './package6-document-flow-runtime-witness-source.mjs';
const deny=()=>Error('P6_JOURNEY_NATIVE_CONTROLLER_DENIED');
const own=(v,k)=>{if(!v||types.isProxy(v))throw deny();const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))throw deny();return d.value;};
const method=(v,k)=>{const fn=own(v,k);if(typeof fn!=='function'||types.isProxy(fn))throw deny();return(...a)=>Reflect.apply(fn,v,a);};
const flags=Object.freeze({nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,processShutdownProven:false});
function freezeDto(value){if(value&&typeof value==='object'){for(const item of Object.values(value))freezeDto(item);Object.freeze(value);}return value;}
export function createDocumentJourneyNativeController({plan,db,modules,factories,env,startedAtMs,now,assertScope,
 seedData,seedIo,journeyIo,routeDependencies,officeUid,adminUid,employeeUid}){
 if(own(plan,'bundleSha256')!==LOCK_RUNTIME_BUNDLE||typeof now!=='function'||typeof assertScope!=='function'||!Number.isSafeInteger(startedAtMs)||startedAtMs<0)throw deny();
 if(!db||types.isProxy(db))throw deny();
 const names=['prepareHost','createLedger','createBinding','createJournal','installWitness','prepareSeedPlan','createSeedJournal','createTransport'];
 const f=Object.fromEntries(names.map(k=>[k,method(factories,k)]));
 const Timestamp=own(own(modules,'timestamp.js'),'Timestamp'),fromProto=method(Timestamp,'fromProto');
 const Batch=own(own(modules,'write-batch.js'),'WriteBatch'),batchPrototype=own(Batch,'prototype'),batchCreate=own(batchPrototype,'create'),batchCommit=own(batchPrototype,'commit');
 const dbPrototype=Object.getPrototypeOf(db),originalRequest=own(dbPrototype,'request'),originalBatch=own(dbPrototype,'batch');
 if(Object.hasOwn(db,'request')||Object.hasOwn(db,'batch')||[originalRequest,originalBatch,batchCreate,batchCommit].some(fn=>typeof fn!=='function'||types.isProxy(fn)))throw deny();
 let phase='PREPARED',unsafe=false,busy=false,used=false,closed=false,primary=null,seedPending=false,seedCalls=0,seedBound=false,seedHook;
 let host,ledger,journal,seedJournal,binding,witness,transport,backend,values;const closure=[];
 const fail=code=>{unsafe=true;primary??=code;throw deny();};
 function scope(){const stamp=now();if(unsafe||closed||!Number.isSafeInteger(stamp)||stamp<startedAtMs||stamp>=startedAtMs+240000||assertScope()!==true||unsafe)fail('SCOPE');return true;}
 function health(){scope();if(transport&&transport.assertCurrent()!==true)fail('TRANSPORT');for(const c of [host,ledger,journal,seedJournal,binding])if(c){const d=c.diagnostic();if(d.unsafe||d.closed)fail('COMPONENT');}scope();}
 function encode(v){
  if(values.isTimestamp(v)){const t=values.readTimestamp(v);return {timestampValue:{...(t.seconds?{seconds:String(t.seconds)}:{}),...(t.nanoseconds?{nanos:t.nanoseconds}:{})}};}
  if(v===null)return {nullValue:'NULL_VALUE'};
  if(typeof v==='string')return {stringValue:v};if(typeof v==='boolean')return {booleanValue:v};
  if(typeof v==='number'&&Number.isSafeInteger(v))return {integerValue:v};
  if(!v||types.isProxy(v)||![Object.prototype,null].includes(Object.getPrototypeOf(v)))fail('SEED_DATA');
  return {mapValue:{fields:Object.fromEntries(Reflect.ownKeys(v).map(k=>[k,encode(own(v,k))]))}};
 }
 function admitPaths(paths){
  // Called only after actual journal prewrite/fsync. No sidecar reference or
  // route reply may allocate path permissions on its own.
  for(const path of paths){const [collection,id]=path.split('/');const d=backend.diagnostic();
   if(collection==='publicIntakeUploadAuthorizations'&&!d.grant)backend.admitGrant(id);
   else if(collection==='sensitiveDownloadApprovals'&&!d.approval)backend.admitApproval(id);
   else if(collection==='sensitiveVaultAuditEvents')backend.admitAudit(id);
  }
 }
 async function prepare(){
  if(used||busy)fail('PREPARE_ORDER');used=true;busy=true;
  try{
   scope();phase='PREPARING';host=f.prepareHost({db,modules,qualificationMaxAttempts:1});values=host.valueContract;
   const seed=values.snapshotValue(seedData),access=own(seed,'publicAccess');
   if(Reflect.ownKeys(seed).sort().join('|')!=='name|payrollIdUploadCount|publicAccess|w4Completed'||own(seed,'name')!=='Synthetic'||own(seed,'payrollIdUploadCount')!==0||own(seed,'w4Completed')!==false
    ||Reflect.ownKeys(access).sort().join('|')!=='expiresAt|tokenHash'||typeof own(access,'tokenHash')!=='string'||!/^[a-f0-9]{64}$/.test(own(access,'tokenHash'))||!values.isTimestamp(own(access,'expiresAt')))fail('SEED_SCHEMA');
   const expiry=values.readTimestamp(own(access,'expiresAt')),expiryMs=expiry.seconds*1000+expiry.nanoseconds/1000000;
   if(!Number.isFinite(expiryMs)||expiryMs<=startedAtMs||expiryMs>startedAtMs+240000)fail('SEED_EXPIRY');
   const fields=encode(seed).mapValue.fields;
   ledger=f.createLedger({plan,db,isTimestamp:values.isTimestamp,readTimestamp:values.readTimestamp,isServerTimestamp:values.isServerTimestamp,isDelete:values.isDelete,earliestMillis:startedAtMs});
   const seedPlan=f.prepareSeedPlan({owner:plan.owner,sourceBucket:plan.sourceBucket,scanBucket:plan.scanBucket});
   if(seedPlan.bundleSha256!==plan.bundleSha256||seedPlan.intakePath!==plan.intakePath||seedPlan.journalFile===plan.journalFile)fail('SEED_PLAN');
   seedJournal=f.createSeedJournal(seedPlan,seedIo);journal=f.createJournal(plan,journeyIo);
   backend=createDocumentJourneyBackendGuard({db,routeDependencies,intakeId:plan.intakeId,officeUid,adminUid,employeeUid});
   transport=f.createTransport({db,startedAtMs,assertScope:scope,now,backendGuard:backend});transport.install();health();
   // Global query emptiness comes from a fresh independently owned backend,
   // not extra queries silently added to the six-query canonical allowance.
   for(const path of [plan.intakePath,plan.vaultPath,'sensitiveVaultAuditState/head']){const snap=await db.doc(path).get();health();if(snap.exists!==false)fail('ABSENCE');}
   const seedToken=ledger.begin({kind:'INTAKE_SEED',writes:[{kind:'create',path:plan.intakePath,value:seed,merge:false}]});
   const expected={database:'projects/'+plan.project+'/databases/(default)',writes:[{update:{name:'projects/'+plan.project+'/databases/(default)/documents/'+plan.intakePath,fields},currentDocument:{exists:false}}]};
   seedHook=async function(...args){
    if(this!==db||args.length!==4||args[0]!=='commit'||typeof args[2]!=='string'||! /^[A-Za-z0-9_-]{1,128}$/.test(args[2])||seedPending||seedCalls||phase!=='SEEDING')fail('SEED_DISPATCH');
    if(args[3]!==undefined){const codes=args[3];if(!Array.isArray(codes)||types.isProxy(codes)||Object.getPrototypeOf(codes)!==Array.prototype||codes.length>32||Reflect.ownKeys(codes).length!==codes.length+1)fail('SEED_RETRY_ARGUMENT');for(let i=0;i<codes.length;i++){const n=own(codes,String(i));if(!Number.isInteger(n)||n<0||n>16)fail('SEED_RETRY_ARGUMENT');}}
    seedPending=true;seedCalls++;
    try{
     health();const captured=captureDocumentCommitRequest(args[1]);
     if(!isDeepStrictEqual(args[1],expected)||!isDeepStrictEqual(captured.paths,[plan.intakePath]))fail('SEED_REQUEST');
     const token=seedJournal.before({kind:'INTAKE_CREATE',paths:[plan.intakePath],requestSha256:captured.sha256});health();
     if(captureDocumentCommitRequest(args[1]).sha256!==captured.sha256)fail('SEED_MUTATION');
     const outgoing=freezeDto(structuredClone(args[1]));
     if(captureDocumentCommitRequest(outgoing).sha256!==captured.sha256)fail('SEED_MUTATION');
     // The installed current-lock transport forces retry:null and bounded GAX
     // timeout. Do not forward WriteBatch's retry-code expansion either.
     const response=await Reflect.apply(originalRequest,db,['commit',outgoing,args[2],undefined]);health();
     const digest=captureDocumentCommitResponse(response),copy=structuredClone(response);
     if(captureDocumentCommitResponse(copy)!==digest||captureDocumentCommitRequest(args[1]).sha256!==captured.sha256||!Array.isArray(copy.writeResults)||copy.writeResults.length!==1||Reflect.ownKeys(copy).some(k=>!['commitTime','writeResults'].includes(k)))fail('SEED_RESPONSE');
     const result=copy.writeResults[0];if(Reflect.ownKeys(result).some(k=>!['updateTime','transformResults'].includes(k))||!result.updateTime||!copy.commitTime
      ||Object.hasOwn(result,'transformResults')&&(!Array.isArray(result.transformResults)||result.transformResults.length!==0))fail('SEED_RESPONSE');
     seedJournal.after(token,digest);health();
     if(captureDocumentCommitResponse(response)!==digest)fail('SEED_RESPONSE_MUTATION');
     await ledger.observe(seedToken,{commitTime:fromProto(copy.commitTime),writes:[{path:plan.intakePath,updateTime:fromProto(result.updateTime),transforms:[]}]});health();
     if(captureDocumentCommitResponse(response)!==digest)fail('SEED_RESPONSE_MUTATION');seedBound=true;return response;
    }catch(error){unsafe=true;primary??='SEED_FAILED';throw error;}finally{seedPending=false;}
   };
   Object.defineProperty(db,'request',{value:seedHook,configurable:true,writable:false});phase='SEEDING';
   const batch=Reflect.apply(originalBatch,db,[]);
   if(Object.getPrototypeOf(batch)!==batchPrototype||Object.hasOwn(batch,'create')||Object.hasOwn(batch,'commit')||own(batchPrototype,'create')!==batchCreate||own(batchPrototype,'commit')!==batchCommit)fail('SEED_BATCH');
   if(Reflect.apply(batchCreate,batch,[db.doc(plan.intakePath),seed])!==batch)fail('SEED_BATCH');
   await Reflect.apply(batchCommit,batch,[]);health();
   if(seedCalls!==1||!seedBound||seedPending||own(db,'request')!==seedHook)fail('SEED_ASSOCIATION');
   if(!Reflect.deleteProperty(db,'request')||Object.hasOwn(db,'request')||own(dbPrototype,'request')!==originalRequest)fail('SEED_RESTORE');
   seedHook=null;phase='INSTALLING';
   const journalPorts=Object.freeze({before(input){const paths=Object.freeze([...input.paths]);const token=journal.before({...input,paths});health();admitPaths(paths);health();return token;},after:(...args)=>journal.after(...args)});
   binding=f.createBinding({ledger,journal:journalPorts});
   witness=f.installWitness(db,{env,allowed:path=>[plan.intakePath,plan.vaultPath,'sensitiveVaultAuditState/head'].includes(path)||/^(publicIntakeUploadAuthorizations|sensitiveDownloadApprovals|sensitiveVaultAuditEvents)\//.test(path),fromProto,journal:binding.journalPorts});
   binding.attachWitness(witness);host.install({binding});health();phase='READY';
   return Object.freeze({seedWrites:1,applicationWrites:0,...flags});
  }catch(error){unsafe=true;primary??='PREPARE';phase='FAILED';throw error;}finally{busy=false;}
 }
 async function validate(){if(busy||phase!=='READY')fail('VALIDATE_ORDER');busy=true;try{health();await ledger.validate();health();const d=ledger.diagnostic(),j=journal.diagnostic();if(d.seedWrites!==1||d.applicationWrites!==31||d.trackedPaths!==13||d.auditPaths!==8||d.pending||j.plannedWrites!==31||j.pending)fail('FINAL_COUNTS');phase='VALIDATED';return Object.freeze({...d,...flags});}catch(error){unsafe=true;primary??='VALIDATE';throw error;}finally{busy=false;}}
 function close(){if(closed)return;if(busy||seedPending||transport?.diagnostic().pending||transport?.diagnostic().openStreams)fail('CLOSE_PENDING');
  // A failed seed leaves its rejecting request hook installed. Only native
  // client termination can retire that client; no unguarded restoration.
  for(const [name,c,key]of [['HOST',host,'close'],['BINDING',binding,'close'],['LEDGER',ledger,'close'],['WITNESS',witness,'cancel'],['JOURNAL',journal,'close'],['SEED_JOURNAL',seedJournal,'close'],['TRANSPORT',transport,'close']])if(c)try{c[key]();}catch{unsafe=true;closure.push(name);}
  if(backend&&transport?.diagnostic().closed)try{backend.close();}catch{unsafe=true;closure.push('BACKEND');}
  closed=true;phase='CLOSED';if(unsafe)throw deny();
 }
 return Object.freeze({prepare,validate,close,database(){health();if(phase!=='READY')fail('READY');return db;},assertReady(){health();if(phase!=='READY')fail('READY');return true;},
  diagnostic:()=>Object.freeze({phase,used,busy,unsafe,closed,primary,seedCalls,seedBound,seedPending,ledger:ledger?.diagnostic()??null,journal:journal?.diagnostic()??null,closure:Object.freeze([...closure]),transport:transport?.diagnostic()??{pending:0,openStreams:0},...flags})});
}
